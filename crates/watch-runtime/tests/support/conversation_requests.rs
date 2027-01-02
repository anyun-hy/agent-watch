use agent_watch_core::{
    conversation_sync::{
        ConversationExportSourceExpectation, ExportOverwriteTargetIdentity, SyncIdentityExpectation,
    },
    error::{CoreError, Result},
};
use agent_watch_runtime::{conversation_sync, storage::StateStore};
use serde_json::Value;
use std::{collections::BTreeMap, path::Path};

pub fn identity_from_status(status: &Value) -> Result<SyncIdentityExpectation> {
    let missing = || {
        CoreError::new(
            "missing_sync_identity",
            "Fixture is missing a committed account",
        )
    };
    let string = |key: &str| status[key].as_str().map(str::to_owned).ok_or_else(missing);
    let number = |key: &str| status[key].as_u64().ok_or_else(missing);
    Ok(SyncIdentityExpectation {
        source_archive_id: string("source_archive_id")?,
        source_archive_revision: number("source_archive_revision")?,
        source_data_domain: string("source_data_domain")?,
        target_archive_id: string("target_archive_id")?,
        target_archive_revision: number("target_archive_revision")?,
        target_data_domain: string("target_data_domain")?,
        expected_relation_revision: number("revision")?,
        expected_policy_epoch: number("conversation_sync_policy_epoch")?,
    })
}

pub fn identity(
    store: &StateStore,
    agent: &str,
    source: &str,
    target: &str,
) -> Result<SyncIdentityExpectation> {
    identity_from_status(&conversation_sync::query_sync_authorization(
        store,
        agent,
        Some(source),
        Some(target),
    )?)
}

#[allow(clippy::too_many_arguments)]
pub fn save_sync_authorization(
    store: &StateStore,
    agent: &str,
    source: &str,
    target: &str,
    enabled: bool,
    manual: bool,
    auto: bool,
    manual_ids: &[String],
    auto_ids: &[String],
    revision: Option<u64>,
) -> Result<Value> {
    let revision = revision.ok_or_else(|| {
        CoreError::new(
            "missing_expected_revision",
            "Fixture requires an explicit revision",
        )
    })?;
    let mut expected = identity(store, agent, source, target)?;
    expected.expected_relation_revision = revision;
    conversation_sync::save_sync_authorization_with_identity(
        store,
        agent,
        source,
        target,
        enabled,
        manual,
        auto,
        manual_ids,
        auto_ids,
        revision,
        Some(&expected),
    )
}

#[allow(dead_code)]
pub fn execute_cross_account_sync(
    store: &StateStore,
    agent: &str,
    operation: &str,
    source: &str,
    target: &str,
    ids: &[String],
    allow_degraded: bool,
) -> Result<Value> {
    let expected = identity(store, agent, source, target)?;
    conversation_sync::execute_cross_account_sync_with_identity(
        store,
        agent,
        operation,
        source,
        target,
        ids,
        allow_degraded,
        Some(&expected),
    )
}

#[allow(dead_code)]
pub fn probe_overwrite_target_identity(path: &Path) -> Option<ExportOverwriteTargetIdentity> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    Some(ExportOverwriteTargetIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
        size: meta.len(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
    })
}

#[allow(dead_code)]
pub fn export_expectation_from_list(
    list: &Value,
    ids: &[String],
    allow_overwrite: bool,
) -> Result<ConversationExportSourceExpectation> {
    export_expectation_from_list_with_target(list, ids, allow_overwrite, None)
}

#[allow(dead_code)]
pub fn export_expectation_from_list_with_target(
    list: &Value,
    ids: &[String],
    allow_overwrite: bool,
    overwrite_target: Option<&Path>,
) -> Result<ConversationExportSourceExpectation> {
    let missing = || CoreError::new("missing_export_source_expectation", "List missing source archive");
    let source_archive_id = list["archive_id"].as_str().map(str::to_owned).ok_or_else(missing)?;
    let source_archive_revision = list["archive_revision"].as_u64().filter(|&v| v > 0).ok_or_else(missing)?;
    let source_data_domain = list["data_domain"].as_str().map(str::to_owned).ok_or_else(missing)?;
    let rows = list["conversations"].as_array().ok_or_else(missing)?;
    let mut expected_record_digests = BTreeMap::new();
    for id in ids {
        if let Some(digest) = rows
            .iter()
            .find(|r| r["conversation_id"].as_str() == Some(id.as_str()))
            .and_then(|r| r["record_digest"].as_str())
        {
            expected_record_digests.insert(id.clone(), digest.to_owned());
        }
    }
    let overwrite_target_identity = if allow_overwrite {
        overwrite_target.and_then(probe_overwrite_target_identity)
    } else {
        None
    };
    Ok(ConversationExportSourceExpectation {
        source_archive_id,
        source_archive_revision,
        source_data_domain,
        expected_record_digests,
        allow_overwrite,
        overwrite_target_identity,
    })
}

#[allow(dead_code)]
pub fn export_conversations_to_file(
    store: &StateStore,
    agent: &str,
    source: &str,
    ids: &[String],
    destination: &Path,
) -> Result<Value> {
    let list = conversation_sync::list_slot_conversations(store, agent, source)?;
    let exp = export_expectation_from_list(&list, ids, false)?;
    conversation_sync::export_conversations_to_file_with_expectation(
        store,
        agent,
        source,
        ids,
        destination,
        Some(&exp),
    )
}
