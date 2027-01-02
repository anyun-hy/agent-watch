//! Signed releases and bounded ZIP extraction. Network and installation are
//! injected; an absent source/key is explicitly unconfigured, never online.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use agent_watch_core::error::{CoreError, Result};
use rsa::sha2::{Digest, Sha256};
use rsa::{pkcs1v15::VerifyingKey, pkcs8::DecodePublicKey, signature::Verifier, RsaPublicKey};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};
use zip::ZipArchive;

mod permissions;
pub const MAX_ARCHIVE: u64 = 1024 * 1024 * 1024;
pub const MAX_EXPANDED: u64 = 2 * MAX_ARCHIVE;
const MAX_FILES: usize = 100_000;
fn err(c: &str, m: &str) -> CoreError {
    CoreError::new(c, m)
}
fn io(_: std::io::Error) -> CoreError {
    err("update_io_failed", "更新文件操作失败")
}
pub trait UpdateOs {
    fn architecture(&mut self) -> Result<String>;
    fn verify_app(&mut self, path: &Path, version: &str) -> Result<()>;
    fn health(&mut self) -> Result<()>;
    fn installed_version(&mut self, _app: &Path) -> Result<String> {
        Err(err(
            "update_adapter_unavailable",
            "更新适配器未提供已装版本",
        ))
    }
    fn installed_build(&mut self, _app: &Path) -> Result<Option<u64>> {
        Ok(None)
    }
    fn macos_version(&mut self) -> Result<(u64, u64)> {
        Err(err(
            "update_adapter_unavailable",
            "更新适配器未提供系统版本",
        ))
    }
    fn app_running(&mut self, _app: &Path) -> Result<bool> {
        Err(err(
            "update_adapter_unavailable",
            "更新适配器未提供应用运行状态",
        ))
    }
    fn root_helper_hash(&mut self) -> Result<Option<String>> {
        Err(err(
            "update_adapter_unavailable",
            "更新适配器未提供系统组件状态",
        ))
    }
    fn gateway_install_needs_admin_upgrade(&mut self, _release: &Release) -> Result<bool> {
        Ok(false)
    }
    fn should_reset_accessibility(&self, app: &Path) -> bool {
        app == Path::new("/Applications/Agent Watch.app")
    }
    fn reset_accessibility(&mut self, _app: &Path, _bundle: &str) -> Result<()> {
        Err(err(
            "update_adapter_unavailable",
            "更新适配器未提供辅助功能重置",
        ))
    }
    fn restart_agent(&mut self) -> Result<()> {
        Err(err(
            "update_adapter_unavailable",
            "更新适配器未提供后台重启",
        ))
    }
    fn agent_healthy(&mut self) -> Result<bool> {
        Err(err(
            "update_adapter_unavailable",
            "更新适配器未提供后台健康状态",
        ))
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub build: Option<u64>,
    pub archive_url: String,
    pub archive_sha256: String,
    pub architecture: String,
    pub files: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub enum VerifiedUpdateStage {
    Current {
        current_version: String,
        current_build: Option<u64>,
    },
    Available {
        stage_dir: PathBuf,
        app_path: PathBuf,
        release: Release,
        current_version: String,
        current_build: Option<u64>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReleaseMetadata {
    pub notes: Option<String>,
    pub archive_size: Option<u64>,
}

pub fn parse_verified_manifest_metadata(payload: &[u8]) -> ReleaseMetadata {
    let Ok(v) = crate::storage::strict_json(payload) else {
        return ReleaseMetadata::default();
    };
    let notes = v
        .get("notes")
        .or_else(|| v.get("release_notes"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(8000).collect::<String>());
    let archive_size = v
        .get("archive_size")
        .and_then(Value::as_u64)
        .filter(|n| *n > 0 && *n <= MAX_ARCHIVE);
    ReleaseMetadata {
        notes,
        archive_size,
    }
}

pub fn update_status_path(storage: &crate::storage::StateStore) -> PathBuf {
    storage.paths.watch().join("state/update-status.json")
}

pub fn record_update_status(storage: &crate::storage::StateStore, value: &Value) {
    let _ = storage.private_dir(&storage.paths.watch().join("state"));
    let _ = storage.atomic_json(&update_status_path(storage), value);
}

pub fn read_update_status(storage: &crate::storage::StateStore) -> Value {
    storage
        .read_json(&update_status_path(storage), Value::Null)
        .unwrap_or(Value::Null)
}

pub fn update_progress_path(storage: &crate::storage::StateStore) -> PathBuf {
    storage.paths.watch().join("state/update-progress.json")
}

pub fn record_update_progress(storage: &crate::storage::StateStore, value: &Value) {
    let _ = storage.private_dir(&storage.paths.watch().join("state"));
    let _ = storage.atomic_json(&update_progress_path(storage), value);
}

pub fn read_update_progress(storage: &crate::storage::StateStore) -> Value {
    storage
        .read_json(&update_progress_path(storage), Value::Null)
        .unwrap_or(Value::Null)
}

/// Marks a residual `"relaunching"` progress file as `"completed"` once the newly
/// launched daemon is up, preventing `state/update-progress.json` from remaining
/// stuck at `"relaunching"` indefinitely after an upgrade finishes.
pub fn finalize_relaunch_update_progress(storage: &crate::storage::StateStore, now: f64) {
    let current = read_update_progress(storage);
    if current.get("phase").and_then(Value::as_str) != Some("relaunching") {
        return;
    }
    let updated_at = current.get("updated_at").and_then(Value::as_f64).unwrap_or(0.0);
    if now.is_finite() && updated_at.is_finite() && now - updated_at < 2.0 {
        return;
    }
    record_update_progress(
        storage,
        &serde_json::json!({
            "schema": 1,
            "phase": "completed",
            "percent": 100,
            "updated_at": now,
            "message": "应用与后台已完成更新并正常运行"
        }),
    );
}

pub fn fetch_github_release_notes_fallback(
    source_url: &str,
    version: &str,
    proxy_url: Option<&str>,
) -> Option<String> {
    if !source_url.starts_with("https://github.com/anyun-hy/agent-watch/") {
        return None;
    }
    let clean_ver = version.trim().trim_start_matches('v');
    if clean_ver.is_empty()
        || !clean_ver
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'.')
    {
        return None;
    }
    let api_url =
        format!("https://api.github.com/repos/anyun-hy/agent-watch/releases/tags/v{clean_ver}");
    for candidate_proxy in [proxy_url, None] {
        let mut builder = ureq::Agent::config_builder()
            .max_redirects(2)
            .http_status_as_error(false)
            .timeout_connect(Some(std::time::Duration::from_secs(3)))
            .timeout_global(Some(std::time::Duration::from_secs(4)));
        if let Some(p) = candidate_proxy {
            let Ok(proxy) = ureq::Proxy::new(p) else {
                continue;
            };
            builder = builder.proxy(Some(proxy));
        } else {
            builder = builder.proxy(None);
        }
        let agent: ureq::Agent = builder.build().into();
        let Ok(resp) = agent
            .get(&api_url)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "AgentWatchUpdater/1")
            .call()
        else {
            continue;
        };
        if resp.status().as_u16() != 200 {
            continue;
        }
        let mut raw = String::new();
        if resp
            .into_body()
            .into_reader()
            .take(65536)
            .read_to_string(&mut raw)
            .is_ok()
        {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                if let Some(body) = val
                    .get("body")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return Some(body.chars().take(6000).collect());
                }
            }
        }
    }
    None
}

pub fn is_newer_release(
    current_version: &str,
    current_build: Option<u64>,
    incoming_version: &str,
    incoming_build: Option<u64>,
) -> Result<bool> {
    match version_tuple(incoming_version)?.cmp(&version_tuple(current_version)?) {
        std::cmp::Ordering::Greater => Ok(true),
        std::cmp::Ordering::Less => Ok(false),
        std::cmp::Ordering::Equal => match (current_build, incoming_build) {
            (Some(cur), Some(inc)) => Ok(inc > cur),
            _ => Ok(false),
        },
    }
}
pub fn check_configured(url: &str, key: &str) -> Result<()> {
    if url.is_empty() || key.is_empty() {
        return Err(err(
            "update_unconfigured",
            "尚未配置自有发布源和固定公钥；未连接上游 main",
        ));
    }
    if !safe_https(url) {
        return Err(err(
            "unsafe_update_url",
            "更新地址必须是无凭据的 HTTPS 地址",
        ));
    }
    Ok(())
}
pub fn verify_manifest(
    payload: &[u8],
    signature: &[u8],
    public_pem: &str,
    architecture: &str,
) -> Result<Release> {
    if payload.len() > 2_000_000
        || signature.len() > 8192
        || !public_pem.contains("BEGIN PUBLIC KEY")
        || public_pem.len() > 16384
    {
        return Err(err("invalid_release", "更新清单或固定公钥格式错误"));
    }
    let key = RsaPublicKey::from_public_key_pem(public_pem)
        .map_err(|_| err("update_key_missing", "需要固定的 RSA 发布公钥"))?;
    let verifier = VerifyingKey::<Sha256>::new(key);
    let sig = rsa::pkcs1v15::Signature::try_from(signature)
        .map_err(|_| err("release_signature_invalid", "更新签名格式错误"))?;
    verifier
        .verify(payload, &sig)
        .map_err(|_| err("release_signature_invalid", "更新签名不符合固定发布公钥"))?;
    let v = crate::storage::strict_json(payload)
        .map_err(|_| err("invalid_release", "签名清单不是有效 JSON"))?;
    if v["schema"] != 1 || v["runtime_schema"] != 2 || v["admin_abi"] != 1 {
        return Err(err(
            "release_incompatible",
            "更新协议、数据格式或管理组件接口不兼容",
        ));
    }
    let version = v["version"]
        .as_str()
        .ok_or_else(|| err("invalid_release_version", "缺少版本号"))?;
    version_tuple(version)?;
    let build = match v.get("build") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => Some(
            n.as_u64()
                .filter(|b| *b > 0)
                .ok_or_else(|| err("invalid_release_version", "构建号必须为正整数"))?,
        ),
        Some(Value::String(s)) => Some(
            s.parse::<u64>()
                .ok()
                .filter(|b| *b > 0)
                .ok_or_else(|| err("invalid_release_version", "构建号必须为正整数"))?,
        ),
        _ => return Err(err("invalid_release_version", "构建号格式无效")),
    };
    let arch = v["architecture"]
        .as_str()
        .ok_or_else(|| err("invalid_release", "缺少架构"))?;
    if arch != architecture && arch != "universal" {
        return Err(err("architecture_mismatch", "更新包架构不匹配"));
    }
    let files = v["files"]
        .as_object()
        .filter(|x| !x.is_empty())
        .ok_or_else(|| err("invalid_release", "缺少完整文件清单"))?
        .iter()
        .map(|(k, v)| {
            Ok((
                safe_member(k)?,
                v.as_str()
                    .filter(|x| x.len() == 64 && x.bytes().all(|b| b.is_ascii_hexdigit()))
                    .ok_or_else(|| err("invalid_release", "文件哈希无效"))?
                    .into(),
            ))
        })
        .collect::<Result<_>>()?;
    let archive_sha256 = v["archive_sha256"]
        .as_str()
        .filter(|x| x.len() == 64 && x.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| err("invalid_release", "归档哈希无效"))?
        .into();
    let archive_url = v["archive_url"]
        .as_str()
        .ok_or_else(|| err("invalid_release", "缺少归档地址"))?
        .into();
    Ok(Release {
        version: version.into(),
        build,
        archive_url,
        archive_sha256,
        architecture: arch.into(),
        files,
    })
}
pub fn verify_extract(archive: &Path, destination: &Path, release: &Release) -> Result<()> {
    let meta = fs::metadata(archive).map_err(io)?;
    if meta.len() > MAX_ARCHIVE {
        return Err(err("oversize_release", "更新包超过大小上限"));
    }
    let mut z = ZipArchive::new(fs::File::open(archive).map_err(io)?)
        .map_err(|_| err("invalid_release", "更新归档无效"))?;
    let mut seen = BTreeSet::new();
    let mut expanded = 0u64;
    for i in 0..z.len() {
        let mut f = z
            .by_index(i)
            .map_err(|_| err("invalid_release", "更新归档条目无效"))?;
        let name = safe_member(f.name())?;
        if !seen.insert(name.clone()) {
            return Err(err("unsafe_archive", "更新包包含重复路径"));
        }
        if seen.len() > MAX_FILES {
            return Err(err("oversize_release", "更新包文件数过多"));
        }
        permissions::validate_entry(f.is_dir(), f.unix_mode())?;
        if f.is_dir() {
            continue;
        }
        if !release.files.contains_key(&name) {
            return Err(err("unlisted_file", "更新包存在未签名列出的文件"));
        }
        expanded = expanded
            .checked_add(f.size())
            .ok_or_else(|| err("oversize_release", "更新包过大"))?;
        if expanded > MAX_EXPANDED {
            return Err(err("oversize_release", "更新包展开后过大"));
        }
        let target = permissions::prepare_parent(destination, &name)?;
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&target)
            .map_err(io)?;
        out.set_permissions(fs::Permissions::from_mode(0o600)).map_err(io)?;
        let mut h = Sha256::new();
        let mut b = [0u8; 65536];
        loop {
            let n = f.read(&mut b).map_err(io)?;
            if n == 0 {
                break;
            }
            h.update(&b[..n]);
            out.write_all(&b[..n]).map_err(io)?;
        }
        let actual = hex(h.finalize().as_slice());
        if actual != release.files[&name] {
            return Err(err("release_hash_mismatch", "更新文件校验失败"));
        }
    }
    if seen
        .iter()
        .filter(|x| !x.ends_with('/'))
        .collect::<BTreeSet<_>>()
        != release.files.keys().collect()
    {
        return Err(err("release_incomplete", "更新包文件缺失"));
    }
    validate_release_components(release)?;
    permissions::apply(destination, release)
}

const REQUIRED_RELEASE_FILES: [&str; 6] = [
    "runtime/watch-engine",
    "runtime/watch-native-observer",
    "runtime/BuildInfo.plist",
    "runtime/watch-admin.sh",
    "runtime/watch-process-control",
    "app/Agent Watch.app/Contents/Info.plist",
];

const REQUIRED_PARITY_COMPONENTS: [&str; 5] = [
    "watch-engine",
    "watch-native-observer",
    "watch-process-control",
    "watch-admin.sh",
    "BuildInfo.plist",
];

const OPTIONAL_PARITY_COMPONENTS: [&str; 4] = [
    "watch-gateway-broker",
    "watch-vpn-core",
    "watch-native-collector.zsh",
    "BuildIdentity.json",
];

fn validate_release_components(release: &Release) -> Result<()> {
    for required in REQUIRED_RELEASE_FILES {
        if !release.files.contains_key(required) {
            return Err(err("release_incomplete", "更新包缺少必要组件"));
        }
    }
    for name in REQUIRED_PARITY_COMPONENTS {
        let runtime = format!("runtime/{name}");
        let bundled = format!("app/Agent Watch.app/Contents/Resources/{name}");
        if !release.files.contains_key(&runtime)
            || release.files.get(&runtime) != release.files.get(&bundled)
        {
            return Err(err(
                "release_component_mismatch",
                "应用与后台的原生组件不一致或缺失",
            ));
        }
    }
    for component in OPTIONAL_PARITY_COMPONENTS {
        let runtime = format!("runtime/{component}");
        let bundled = format!("app/Agent Watch.app/Contents/Resources/{component}");
        if (release.files.contains_key(&runtime) || release.files.contains_key(&bundled))
            && release.files.get(&runtime) != release.files.get(&bundled)
        {
            return Err(err(
                "release_component_mismatch",
                "应用与后台的受控网络组件不一致或缺失",
            ));
        }
    }
    Ok(())
}

fn verify_extracted_directory_hashes(payload_dir: &Path, release: &Release) -> Result<()> {
    let dir_meta = fs::symlink_metadata(payload_dir).map_err(io)?;
    if !dir_meta.is_dir() || dir_meta.file_type().is_symlink() {
        return Err(err("unsafe_archive", "暂存解包目录无效"));
    }
    let mut seen = BTreeSet::new();
    let mut stack = vec![payload_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).map_err(io)? {
            let entry = entry.map_err(io)?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(io)?;
            if meta.file_type().is_symlink() {
                return Err(err("unsafe_archive", "暂存更新目录包含符号链接"));
            }
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            if !meta.is_file() {
                return Err(err("unsafe_archive", "暂存更新目录包含特殊文件"));
            }
            let rel = path
                .strip_prefix(payload_dir)
                .map_err(|_| err("unsafe_archive", "暂存文件路径越界"))?
                .to_str()
                .ok_or_else(|| err("unsafe_archive", "暂存文件路径编码无效"))?
                .replace('\\', "/");
            let name = safe_member(&rel)?;
            let Some(expected_hash) = release.files.get(&name) else {
                return Err(err("unlisted_file", "暂存更新目录存在未签名列出的文件"));
            };
            if !seen.insert(name) {
                return Err(err("unsafe_archive", "暂存更新目录包含重复路径"));
            }
            if seen.len() > MAX_FILES {
                return Err(err("oversize_release", "暂存更新文件数过多"));
            }
            let actual = archive_hash(&path)?;
            if &actual != expected_hash {
                return Err(err("release_hash_mismatch", "暂存更新文件哈希校验失败"));
            }
        }
    }
    if seen.iter().collect::<BTreeSet<_>>() != release.files.keys().collect() {
        return Err(err("release_incomplete", "暂存更新包文件缺失"));
    }
    validate_release_components(release)?;
    permissions::apply(payload_dir, release)
}
pub fn archive_hash(archive: &Path) -> Result<String> {
    let mut f = fs::File::open(archive).map_err(io)?;
    let mut h = Sha256::new();
    let mut b = [0u8; 65536];
    loop {
        let n = f.read(&mut b).map_err(io)?;
        if n == 0 {
            break;
        }
        h.update(&b[..n]);
    }
    Ok(hex(h.finalize().as_slice()))
}
pub fn version_tuple(v: &str) -> Result<(u64, u64, u64)> {
    let p: Vec<_> = v.split('.').collect();
    if p.len() != 3 {
        return Err(err("invalid_release_version", "版本号必须为三段数字"));
    }
    let n: Vec<_> = p
        .iter()
        .map(|x| x.parse::<u64>())
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| err("invalid_release_version", "版本号必须为三段数字"))?;
    Ok((n[0], n[1], n[2]))
}
fn safe_https(v: &str) -> bool {
    agent_watch_core::release_source::is_safe_https_url(v)
}
fn archive_origin_ok(manifest_url: &str, archive_url: &str) -> bool {
    agent_watch_core::release_source::archive_origin_allowed(manifest_url, archive_url)
}
fn safe_member(n: &str) -> Result<String> {
    let p = Path::new(n);
    if n.is_empty()
        || n.contains('\\')
        || n.contains('\0')
        || p.is_absolute()
        || n.strip_suffix('/').unwrap_or(n).split('/').any(|part| matches!(part, "" | "." | ".."))
        || p.components().any(|x| matches!(x, Component::ParentDir))
        || !matches!(p.components().next(),Some(Component::Normal(x)) if x=="app"||x=="runtime")
        || n.ends_with(".py")
        || p.file_name()
            .is_some_and(|x| x == "claude-watch.sh" || x == "snapshot.sh")
    {
        return Err(err("unsafe_archive", "更新包包含不安全路径"));
    }
    Ok(n.into())
}
fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char)
    }
    s
}

pub trait Transport {
    fn get(&mut self, url: &str, limit: u64) -> Result<Vec<u8>>;
}
/// Bounded concrete HTTPS transport. It is never called by `check` unless a
/// fixed source and fixed public key have both been supplied.
pub struct UreqTransport;
impl Transport for UreqTransport {
    fn get(&mut self, url: &str, limit: u64) -> Result<Vec<u8>> {
        fetch_https_bounded(url, limit, None)
    }
}

/// HTTPS transport supporting an optional configured loopback proxy (with
/// automatic direct fallback) and strictly allowlisted GitHub Releases
/// redirects. Cryptographic RSA + SHA-256 verification remains mandatory.
pub struct ConfiguredTransport {
    pub proxy_url: Option<String>,
}
impl Transport for ConfiguredTransport {
    fn get(&mut self, url: &str, limit: u64) -> Result<Vec<u8>> {
        if let Some(proxy) = self.proxy_url.as_deref() {
            match fetch_https_bounded_streaming(url, limit, Some(proxy), None, None) {
                Ok(bytes) => return Ok(bytes),
                Err(error) if error.code == "update_download_failed" => {}
                Err(error) => return Err(error),
            }
        }
        fetch_https_bounded_streaming(url, limit, None, None, None)
    }
}

/// Progress-reporting HTTPS transport writing live download telemetry to
/// `state/update-progress.json` for modal UI progress display.
pub struct ProgressConfiguredTransport {
    pub proxy_url: Option<String>,
    pub storage: crate::storage::StateStore,
    pub total_bytes_hint: Option<u64>,
}
impl Transport for ProgressConfiguredTransport {
    fn get(&mut self, url: &str, limit: u64) -> Result<Vec<u8>> {
        let is_archive = limit > 3_000_000;
        if !is_archive {
            record_update_progress(
                &self.storage,
                &serde_json::json!({
                    "schema": 1,
                    "phase": "checking",
                    "percent": 5,
                    "downloaded_bytes": 0,
                    "total_bytes": self.total_bytes_hint,
                    "updated_at": crate::native::now(),
                    "message": "正在读取并核验 RSA 签名更新清单…"
                }),
            );
        }
        let progress_store = is_archive.then_some(&self.storage);
        let result = if let Some(proxy) = self.proxy_url.as_deref() {
            match fetch_https_bounded_streaming(
                url,
                limit,
                Some(proxy),
                progress_store,
                self.total_bytes_hint,
            ) {
                Ok(bytes) => Ok(bytes),
                Err(error) if error.code == "update_download_failed" => {
                    fetch_https_bounded_streaming(
                        url,
                        limit,
                        None,
                        progress_store,
                        self.total_bytes_hint,
                    )
                }
                Err(error) => Err(error),
            }
        } else {
            fetch_https_bounded_streaming(
                url,
                limit,
                None,
                progress_store,
                self.total_bytes_hint,
            )
        };
        if is_archive && result.is_ok() {
            let len = result.as_ref().map(|b| b.len() as u64).unwrap_or(0);
            record_update_progress(
                &self.storage,
                &serde_json::json!({
                    "schema": 1,
                    "phase": "verifying",
                    "percent": 88,
                    "downloaded_bytes": len,
                    "total_bytes": Some(len),
                    "updated_at": crate::native::now(),
                    "message": "下载完成，正在执行整包 SHA-256 与全文件清单核验…"
                }),
            );
        }
        result
    }
}

fn fetch_https_bounded(url: &str, limit: u64, proxy_url: Option<&str>) -> Result<Vec<u8>> {
    fetch_https_bounded_streaming(url, limit, proxy_url, None, None)
}

fn fetch_https_bounded_streaming(
    url: &str,
    limit: u64,
    proxy_url: Option<&str>,
    progress_storage: Option<&crate::storage::StateStore>,
    total_hint: Option<u64>,
) -> Result<Vec<u8>> {
    if !safe_https(url) {
        return Err(err("unsafe_update_url", "更新地址必须是 HTTPS"));
    }
    let timeout = std::time::Duration::from_secs(if limit <= 3_000_000 { 20 } else { 180 });
    let mut builder = ureq::Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(timeout));
    if let Some(proxy_raw) = proxy_url {
        let proxy = ureq::Proxy::new(proxy_raw)
            .map_err(|_| err("update_download_failed", "本地更新代理配置无效"))?;
        builder = builder.proxy(Some(proxy));
    } else {
        builder = builder.proxy(None);
    }
    let agent: ureq::Agent = builder.build().into();
    let mut current = url.to_string();
    for hop in 0..=3 {
        let response = agent
            .get(&current)
            .header("Accept-Encoding", "identity")
            .header("User-Agent", "AgentWatchUpdater/1")
            .call()
            .map_err(|_| err("update_download_failed", "更新下载失败"))?;
        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop == 3 {
                return Err(err("unsafe_update_redirect", "更新源跳转次数超出上限"));
            }
            let location = response
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| err("unsafe_update_redirect", "更新源跳转缺少目标地址"))?;
            let resolved = url::Url::parse(&current)
                .and_then(|base| base.join(location))
                .map_err(|_| err("unsafe_update_redirect", "更新源跳转地址无效"))?
                .to_string();
            if !agent_watch_core::release_source::redirect_allowed(&current, &resolved) {
                return Err(err(
                    "unsafe_update_redirect",
                    "更新源跳转目标不在受控白名单中",
                ));
            }
            current = resolved;
            continue;
        }
        if status != 200 {
            return Err(err("update_download_failed", "更新源未返回完整内容"));
        }
        let header_total = response
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|n| *n > 0 && *n <= limit)
            .or(total_hint);

        let mut reader = response.into_body().into_reader().take(limit + 1);
        let mut v = Vec::with_capacity(
            header_total
                .and_then(|n| usize::try_from(n.min(64 * 1024 * 1024)).ok())
                .unwrap_or(65536),
        );
        let mut chunk = [0u8; 65536];
        let mut last_emit = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_millis(200))
            .unwrap_or_else(std::time::Instant::now);

        if let Some(store) = progress_storage {
            record_update_progress(
                store,
                &serde_json::json!({
                    "schema": 1,
                    "phase": "downloading",
                    "percent": 8,
                    "downloaded_bytes": 0,
                    "total_bytes": header_total,
                    "updated_at": crate::native::now(),
                    "message": "已连接发布源，开始下载完整更新包…"
                }),
            );
        }

        loop {
            let n = reader.read(&mut chunk).map_err(io)?;
            if n == 0 {
                break;
            }
            v.extend_from_slice(&chunk[..n]);
            if v.len() as u64 > limit {
                return Err(err("oversize_release", "下载内容过大"));
            }
            if let Some(store) = progress_storage {
                if last_emit.elapsed() >= std::time::Duration::from_millis(120) {
                    last_emit = std::time::Instant::now();
                    let downloaded = v.len() as u64;
                    let pct = header_total
                        .filter(|t| *t > 0)
                        .map(|t| {
                            let ratio = (downloaded as f64 / t as f64).clamp(0.0, 1.0);
                            (10.0 + ratio * 74.0).round() as u64
                        })
                        .unwrap_or(45);
                    record_update_progress(
                        store,
                        &serde_json::json!({
                            "schema": 1,
                            "phase": "downloading",
                            "percent": pct,
                            "downloaded_bytes": downloaded,
                            "total_bytes": header_total,
                            "updated_at": crate::native::now(),
                            "message": "正在下载已签名完整更新包…"
                        }),
                    );
                }
            }
        }
        return Ok(v);
    }
    Err(err("update_download_failed", "更新下载失败"))
}
#[derive(Debug, Clone)]
pub struct UpdatePaths {
    pub base: PathBuf,
    pub app: PathBuf,
    pub watch: PathBuf,
    /// Recovery-only target for existing schema-1 journals. Native releases
    /// never create, overwrite or remove the old business script.
    pub backend: PathBuf,
}
pub struct Updater<O, T> {
    pub paths: UpdatePaths,
    pub os: O,
    pub transport: T,
}
impl<O: UpdateOs, T: Transport> Updater<O, T> {
    pub fn verify_manifest_envelope(
        &mut self,
        envelope: &[u8],
        key: &str,
    ) -> Result<(Release, ReleaseMetadata)> {
        if envelope.len() > 3_000_000 {
            return Err(err("invalid_release", "更新信封体积异常"));
        }
        let e = crate::storage::strict_json(envelope)
            .map_err(|_| err("invalid_release", "更新信封格式错误"))?;
        let payload = STANDARD
            .decode(
                e["manifest"]
                    .as_str()
                    .ok_or_else(|| err("invalid_release", "缺少清单"))?,
            )
            .map_err(|_| err("invalid_release", "更新清单格式错误"))?;
        let signature = STANDARD
            .decode(
                e["signature"]
                    .as_str()
                    .ok_or_else(|| err("invalid_release", "缺少签名"))?,
            )
            .map_err(|_| err("invalid_release", "更新清单格式错误"))?;
        if payload.len() > 2_000_000 || signature.len() > 8192 {
            return Err(err("invalid_release", "更新清单格式错误"));
        }
        let release = verify_manifest(&payload, &signature, key, &self.os.architecture()?)?;
        let meta = parse_verified_manifest_metadata(&payload);
        Ok((release, meta))
    }

    fn fetch_verified_manifest_envelope(
        &mut self,
        url: &str,
        key: &str,
    ) -> Result<(Vec<u8>, Release, ReleaseMetadata)> {
        check_configured(url, key)?;
        let envelope = self.transport.get(url, 3_000_000)?;
        let (release, meta) = self.verify_manifest_envelope(&envelope, key)?;
        Ok((envelope, release, meta))
    }

    fn fetch_verified_manifest_with_meta(
        &mut self,
        url: &str,
        key: &str,
    ) -> Result<(Release, ReleaseMetadata)> {
        self.fetch_verified_manifest_envelope(url, key)
            .map(|(_, release, meta)| (release, meta))
    }

    pub fn verify_staged_release(
        &mut self,
        stage_dir: &Path,
        url: &str,
        key: &str,
    ) -> Result<Release> {
        let stage_meta = fs::symlink_metadata(stage_dir).map_err(io)?;
        if !stage_meta.is_dir() || stage_meta.file_type().is_symlink() {
            return Err(err("invalid_update_stage", "暂存更新目录无效"));
        }
        let payload_dir = stage_dir.join("payload");
        let app_path = payload_dir.join("app/Agent Watch.app");
        let manifest_path = stage_dir.join("release-manifest.json");
        let release = match fs::symlink_metadata(&manifest_path) {
            Ok(manifest_meta) => {
                if !manifest_meta.is_file()
                    || manifest_meta.file_type().is_symlink()
                    || manifest_meta.len() > 3_000_000
                {
                    return Err(err("staged_manifest_missing", "暂存更新签名清单无效"));
                }
                let envelope = fs::read(&manifest_path).map_err(io)?;
                let (release, _) = self.verify_manifest_envelope(&envelope, key)?;
                release
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let (mut envelope, mut release, _) =
                    self.fetch_verified_manifest_envelope(url, key)?;
                if url.contains("/releases/latest/download/") {
                    if let Ok(staged_ver) = self.os.installed_version(&app_path) {
                        let trimmed = staged_ver.trim();
                        if !trimmed.is_empty()
                            && trimmed != release.version
                            && version_tuple(trimmed).is_ok()
                        {
                            let versioned_url = url.replace(
                                "/releases/latest/download/",
                                &format!("/releases/download/v{trimmed}/"),
                            );
                            if let Ok((ver_env, ver_rel, _)) =
                                self.fetch_verified_manifest_envelope(&versioned_url, key)
                            {
                                envelope = ver_env;
                                release = ver_rel;
                            }
                        }
                    }
                }
                if let Ok(mut mf) = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&manifest_path)
                {
                    let _ = mf.write_all(&envelope);
                }
                release
            }
            Err(e) => return Err(io(e)),
        };
        let current = self.os.installed_version(&self.paths.app)?;
        let current_build = self.os.installed_build(&self.paths.app)?;
        if !is_newer_release(&current, current_build, &release.version, release.build)? {
            return Err(err(
                "release_not_newer",
                "暂存更新包版本不高于当前已安装版本，已拒绝降级或重放安装",
            ));
        }
        verify_extracted_directory_hashes(&payload_dir, &release)?;
        self.os.verify_app(&app_path, &release.version)?;
        Ok(release)
    }

    pub fn fetch_and_verify_staging(&mut self, url: &str, key: &str) -> Result<VerifiedUpdateStage> {
        self.fetch_and_verify_staging_with_existing(url, key, None)
    }

    pub fn fetch_and_verify_staging_with_existing(
        &mut self,
        url: &str,
        key: &str,
        existing_stage: Option<&Path>,
    ) -> Result<VerifiedUpdateStage> {
        let current = self.os.installed_version(&self.paths.app)?;
        let current_build = self.os.installed_build(&self.paths.app)?;
        let (envelope, release) = match self.fetch_verified_manifest_envelope(url, key) {
            Ok((env_bytes, rel, _)) => (Some(env_bytes), rel),
            Err(manifest_err) => {
                if let Some(prev_dir) = existing_stage {
                    if let Ok(reused_rel) = self.verify_staged_release(prev_dir, url, key) {
                        let app_path = prev_dir.join("payload/app/Agent Watch.app");
                        return Ok(VerifiedUpdateStage::Available {
                            stage_dir: prev_dir.to_path_buf(),
                            app_path,
                            release: reused_rel,
                            current_version: current,
                            current_build,
                        });
                    }
                }
                return Err(manifest_err);
            }
        };
        if !is_newer_release(&current, current_build, &release.version, release.build)? {
            return Ok(VerifiedUpdateStage::Current {
                current_version: current,
                current_build,
            });
        }
        if let Some(prev_dir) = existing_stage {
            if let Ok(staged_rel) = self.verify_staged_release(prev_dir, url, key) {
                if staged_rel.version == release.version
                    && staged_rel.build == release.build
                    && staged_rel.archive_sha256 == release.archive_sha256
                {
                    let app_path = prev_dir.join("payload/app/Agent Watch.app");
                    return Ok(VerifiedUpdateStage::Available {
                        stage_dir: prev_dir.to_path_buf(),
                        app_path,
                        release: staged_rel,
                        current_version: current,
                        current_build,
                    });
                }
            }
        }
        let envelope = envelope.expect("remote manifest envelope was fetched");
        let archive_url = &release.archive_url;
        if !safe_https(archive_url) {
            return Err(err(
                "unsafe_update_url",
                "更新地址必须是无凭据的 HTTPS 地址",
            ));
        }
        if !archive_origin_ok(url, archive_url) {
            return Err(err(
                "update_origin_mismatch",
                "清单与更新包必须来自同一已配置发布源",
            ));
        }
        let bytes = self.transport.get(archive_url, MAX_ARCHIVE)?;
        let stage_dir = self
            .paths
            .base
            .join(format!("update-stage-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&stage_dir).map_err(io)?;
        let stage_result = (|| -> Result<PathBuf> {
            let manifest_file = stage_dir.join("release-manifest.json");
            let mut mf = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&manifest_file)
                .map_err(io)?;
            mf.write_all(&envelope).map_err(io)?;
            let zip = stage_dir.join("release.zip");
            fs::write(&zip, &bytes).map_err(io)?;
            if archive_hash(&zip)? != release.archive_sha256 {
                return Err(err("archive_hash_mismatch", "更新包整体校验失败"));
            }
            let payload_dir = stage_dir.join("payload");
            fs::create_dir(&payload_dir).map_err(io)?;
            verify_extract(&zip, &payload_dir, &release)?;
            let _ = fs::remove_file(&zip);
            let app_path = payload_dir.join("app/Agent Watch.app");
            self.os.verify_app(&app_path, &release.version)?;
            Ok(app_path)
        })();
        match stage_result {
            Ok(app_path) => Ok(VerifiedUpdateStage::Available {
                stage_dir,
                app_path,
                release,
                current_version: current,
                current_build,
            }),
            Err(error) => {
                let _ = fs::remove_dir_all(&stage_dir);
                Err(error)
            }
        }
    }

    pub fn check(&mut self, url: &str, key: &str, apply: bool) -> Result<Value> {
        let (release, meta) = self.fetch_verified_manifest_with_meta(url, key)?;
        let current = self.os.installed_version(&self.paths.app)?;
        let current_build = self.os.installed_build(&self.paths.app)?;
        if !is_newer_release(&current, current_build, &release.version, release.build)? {
            return Ok(serde_json::json!({
                "status": "current",
                "version": current,
                "build": current_build,
                "message": "当前已是最新版本"
            }));
        }
        if !apply {
            return Ok(serde_json::json!({
                "status": "available",
                "version": release.version,
                "build": release.build,
                "current_version": current,
                "current_build": current_build,
                "release_notes": meta.notes,
                "archive_size": meta.archive_size,
                "apply_required": true,
                "message": match release.build {
                    Some(b) => format!("发现新版本 {} (Build {})", release.version, b),
                    None => format!("发现新版本 {}", release.version),
                }
            }));
        }
        let archive_url = &release.archive_url;
        if !safe_https(archive_url) {
            return Err(err(
                "unsafe_update_url",
                "更新地址必须是无凭据的 HTTPS 地址",
            ));
        }
        if !archive_origin_ok(url, archive_url) {
            return Err(err(
                "update_origin_mismatch",
                "清单与更新包必须来自同一已配置发布源",
            ));
        }
        if self.os.app_running(&self.paths.app)? {
            return Ok(
                serde_json::json!({"status":"deferred","version":release.version,"build":release.build,"message":"退出监控界面后可应用完整更新"}),
            );
        }
        let bytes = self.transport.get(archive_url, MAX_ARCHIVE)?;
        let dir = self
            .paths
            .base
            .join(format!("update-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).map_err(io)?;
        let zip = dir.join("release.zip");
        fs::write(&zip, &bytes).map_err(io)?;
        if archive_hash(&zip)? != release.archive_sha256 {
            return Err(err("archive_hash_mismatch", "更新包整体校验失败"));
        }
        let payload_dir = dir.join("payload");
        fs::create_dir(&payload_dir).map_err(io)?;
        verify_extract(&zip, &payload_dir, &release)?;
        if let Some(hash) = self.os.root_helper_hash()? {
            if release.files.get("runtime/watch-admin.sh") != Some(&hash) {
                return Ok(
                    serde_json::json!({"status":"administrator_required","version":release.version,"build":release.build,"message":"系统组件需要管理员升级；整包尚未应用"}),
                );
            }
        }
        if self.os.gateway_install_needs_admin_upgrade(&release)? {
            return Ok(
                serde_json::json!({"status":"administrator_required","version":release.version,"build":release.build,"message":"特权网关或内置隧道内核需要管理员升级；整包尚未应用"}),
            );
        }
        self.apply_payload(&payload_dir, &release)?;
        let _ = fs::remove_dir_all(dir);
        Ok(
            serde_json::json!({"status":"ok","version":release.version,"build":release.build,"message":"完整组件已更新并通过组件自检；不代表账号实机验收"}),
        )
    }
    pub fn apply_payload(&mut self, source: &Path, release: &Release) -> Result<()> {
        let targets = [
            (
                source.join("app/Agent Watch.app"),
                self.paths.app.clone(),
            ),
            (source.join("runtime"), self.paths.watch.join("runtime")),
        ];
        for (s, _) in &targets {
            if !s.exists() {
                return Err(err("release_incomplete", "更新包缺少组件"));
            }
        }
        fs::create_dir_all(&self.paths.base).map_err(io)?;
        let journal = self.paths.base.join("update-transaction.json");
        if journal.exists() {
            return Err(err("recovery_required", "先恢复未完成更新事务"));
        }
        let mut records = Vec::new();
        for (incoming, target) in &targets {
            if target.with_extension("cw-new").exists() || target.with_extension("cw-old").exists()
            {
                return Err(err("recovery_required", "更新暂存路径已经存在，未覆盖"));
            }
            records.push(serde_json::json!({"target":target,"stage":target.with_extension("cw-new"),"old":target.with_extension("cw-old"),"existed":target.exists(),"started":false,
                "before":if target.exists(){Some(crate::agent_install::tree(target)?)}else{None},"after":crate::agent_install::tree(incoming)?}));
        }
        let previous_release = self.paths.base.join("release.json");
        let previous_release = if previous_release.exists() {
            Some(
                crate::storage::strict_json(&fs::read(&previous_release).map_err(io)?)
                    .map_err(|_| err("invalid_state", "旧发布记录损坏"))?,
            )
        } else {
            None
        };
        let mut j = serde_json::json!({"schema":2,"phase":"prepared","version":release.version,"previous_release":previous_release,"records":records});
        atomic(&journal, &j)?;
        let result = (|| {
            for (i, (incoming, target)) in targets.iter().enumerate() {
                let r = &mut j["records"][i];
                let stage = PathBuf::from(r["stage"].as_str().unwrap());
                let old = PathBuf::from(r["old"].as_str().unwrap());
                r["started"] = Value::Bool(true);
                atomic(&journal, &j)?;
                copy_entry(incoming, &stage)?;
                if serde_json::to_value(crate::agent_install::tree(&stage)?)
                    .map_err(|_| err("invalid_update_journal", "组件清单无法编码"))?
                    != j["records"][i]["after"]
                {
                    return Err(err("update_source_changed", "复制期间更新组件发生变化"));
                }
                if target.exists() {
                    fs::rename(target, &old).map_err(io)?
                }
                fs::rename(stage, target).map_err(io)?;
            }
            self.os.verify_app(&self.paths.app, &release.version)?;
            self.os.health()?;
            if self.os.should_reset_accessibility(&self.paths.app) {
                // TCC is managed by macOS and cannot be rolled back. Record the
                // attempt before invoking it so interrupted recovery is honest.
                j["accessibility_reset_attempted"] = Value::Bool(true);
                atomic(&journal, &j)?;
                self.os
                    .reset_accessibility(&self.paths.app, "io.local.watchpanel")?;
            }
            self.os.restart_agent()?;
            if !self.os.agent_healthy()? {
                return Err(err("update_health_failed", "新版后台未产生有效心跳"));
            }
            atomic(
                &self.paths.base.join("release.json"),
                &serde_json::json!({"version":release.version,"runtime_schema":2}),
            )?;
            j["phase"] = Value::String("committed".into());
            atomic(&journal, &j)?;
            self.recover().map(|_| ())
        })();
        if let Err(e) = result {
            let reauthorization = self.recover()?;
            if reauthorization {
                return Err(err("update_rolled_back_reauthorization_required",&format!("更新未完成，应用和后台已恢复；辅助功能授权可能已被清除，需在系统提示中重新授权。原因为：{}",e.message)));
            }
            return Err(e);
        }
        Ok(())
    }
    pub fn recover(&mut self) -> Result<bool> {
        let result = self.recover_inner();
        if let Err(mut e) = result {
            let p = self.paths.base.join("update-transaction.json");
            let flagged = fs::symlink_metadata(&p).is_ok_and(|m| {
                m.is_file() && !m.file_type().is_symlink() && m.len() <= 32 * 1024 * 1024
            }) && fs::read(&p)
                .ok()
                .and_then(|bytes| crate::storage::strict_json(&bytes).ok())
                .is_some_and(|j: Value| {
                    j["phase"] != "committed" && j["accessibility_reset_attempted"] == true
                });
            if flagged {
                e.message
                    .push_str("；辅助功能授权可能已被清除，恢复后需在系统提示中重新授权");
            }
            return Err(e);
        }
        result
    }
    fn recover_inner(&mut self) -> Result<bool> {
        let p = self.paths.base.join("update-transaction.json");
        if !p.exists() {
            return Ok(false);
        }
        let metadata = fs::symlink_metadata(&p).map_err(io)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > 32 * 1024 * 1024
        {
            return Err(err("invalid_update_journal", "恢复记录路径或大小无效"));
        }
        let j: Value = crate::storage::strict_json(&fs::read(&p).map_err(io)?)
            .map_err(|_| err("invalid_update_journal", "更新恢复记录无效"))?;
        let rs = j["records"]
            .as_array()
            .filter(|x| (j["schema"] == 1 && x.len() == 3) || (j["schema"] == 2 && x.len() == 2))
            .ok_or_else(|| err("invalid_update_journal", "更新恢复记录无效"))?;
        if j["schema"] != 1 && j["schema"] != 2 {
            return Err(err("invalid_update_journal", "更新恢复记录版本无效"));
        }
        let mut expected = vec![self.paths.app.clone(), self.paths.watch.join("runtime")];
        if j["schema"] == 1 {
            expected.push(self.paths.backend.clone());
        }
        let mut owned = std::collections::BTreeSet::new();
        for (r, expected_target) in rs.iter().zip(expected.iter()) {
            let target = PathBuf::from(
                r["target"]
                    .as_str()
                    .ok_or_else(|| err("invalid_update_journal", "路径无效"))?,
            );
            let old = PathBuf::from(
                r["old"]
                    .as_str()
                    .ok_or_else(|| err("invalid_update_journal", "路径无效"))?,
            );
            let stage = PathBuf::from(
                r["stage"]
                    .as_str()
                    .ok_or_else(|| err("invalid_update_journal", "路径无效"))?,
            );
            let expected_stage = expected_target.with_extension("cw-new");
            let expected_old = expected_target.with_extension("cw-old");
            if target != *expected_target
                || stage != expected_stage
                || old != expected_old
                || !owned.insert(target.clone())
                || !owned.insert(stage.clone())
                || !owned.insert(old.clone())
            {
                return Err(err("invalid_update_journal", "更新恢复路径无效"));
            }
            for candidate in [&target, &old, &stage] {
                if fs::symlink_metadata(candidate)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    return Err(err("invalid_update_journal", "更新恢复路径包含符号链接"));
                }
            }
            if j["schema"] == 2
                && (!r["existed"].is_boolean()
                    || !r["started"].is_boolean()
                    || !r["after"].is_object()
                    || (r["existed"] == true && !r["before"].is_object()))
            {
                return Err(err("invalid_update_journal", "原生更新恢复清单或阶段无效"));
            }
            if j["schema"] == 2 && j["phase"] != "committed" {
                if old.exists()
                    && serde_json::to_value(crate::agent_install::tree(&old)?)
                        .map_err(|_| err("invalid_update_journal", "恢复清单无法编码"))?
                        != r["before"]
                {
                    return Err(err(
                        "update_rollback_conflict",
                        "旧组件被外部修改，保留恢复记录",
                    ));
                }
                if target.exists() && r["started"] == true {
                    let actual = serde_json::to_value(crate::agent_install::tree(&target)?)
                        .map_err(|_| err("invalid_update_journal", "恢复清单无法编码"))?;
                    if actual != r["after"] && actual != r["before"] {
                        return Err(err("update_rollback_conflict", "组件被外部修改，未覆盖"));
                    }
                }
            }
        }
        for r in rs.iter().rev() {
            let target = PathBuf::from(r["target"].as_str().unwrap());
            let old = PathBuf::from(r["old"].as_str().unwrap());
            let stage = PathBuf::from(r["stage"].as_str().unwrap());

            if j["phase"] != "committed" && old.exists() {
                remove(&target)?;
                fs::rename(old, target).map_err(io)?
            } else if j["phase"] == "committed" {
                let _ = remove(&old);
            } else if j["schema"] == 2 && r["existed"] == false && r["started"] == true {
                remove(&target)?;
            }
            let _ = remove(&stage);
        }
        if j["phase"] != "committed" {
            let release = self.paths.base.join("release.json");
            if j["previous_release"].is_null() {
                if release.exists() {
                    fs::remove_file(&release).map_err(io)?;
                }
            } else {
                atomic(&release, &j["previous_release"])?;
            }
            // Restoring bytes alone does not restore a daemon which has
            // already restarted into the failed release. Preserve unloaded
            // preference in the concrete adapter; never start another job.
            if rs.iter().any(|r| r["started"] == true) {
                self.os.restart_agent()?;
            }
        }
        fs::remove_file(p).map_err(io)?;
        Ok(j["phase"] != "committed" && j["accessibility_reset_attempted"] == true)
    }
}
fn atomic(p: &Path, v: &Value) -> Result<()> {
    let data = serde_json::to_vec(v).map_err(|_| err("invalid_update_journal", "无法编码事务"))?;
    if fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(err("unsafe_update_path", "更新记录是符号链接，未写入"));
    }
    let parent = p
        .parent()
        .ok_or_else(|| err("unsafe_update_path", "更新记录路径无效"))?;
    let temp = parent.join(format!(".update-{}", uuid::Uuid::new_v4().simple()));
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
            .map_err(io)?;
        file.write_all(&data)
            .and_then(|_| file.sync_all())
            .map_err(io)?;
        fs::rename(&temp, p).map_err(io)?;
        fs::File::open(parent)
            .and_then(|d| d.sync_all())
            .map_err(io)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}
fn copy_entry(s: &Path, t: &Path) -> Result<()> {
    if s.is_dir() {
        copy_dir(s, t)
    } else {
        if let Some(p) = t.parent() {
            fs::create_dir_all(p).map_err(io)?
        }
        fs::copy(s, t).map_err(io)?;
        Ok(())
    }
}
fn copy_dir(s: &Path, t: &Path) -> Result<()> {
    fs::create_dir_all(t).map_err(io)?;
    for e in fs::read_dir(s).map_err(io)? {
        let e = e.map_err(io)?;
        let p = e.path();
        let d = t.join(e.file_name());
        if p.is_dir() {
            copy_dir(&p, &d)?
        } else {
            fs::copy(p, d).map_err(io)?;
        }
    }
    Ok(())
}
fn remove(p: &Path) -> Result<()> {
    if p.is_dir() {
        fs::remove_dir_all(p).map_err(io)
    } else if p.exists() {
        fs::remove_file(p).map_err(io)
    } else {
        Ok(())
    }
}
