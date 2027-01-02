//! Authenticated encryption-at-rest (`AES-256-GCM` + `HKDF-SHA256`) and opaque
//! local cache container (`~/.cache/io.darwin.prefetch`) for archived multi-account
//! capsules, environment bindings, and private VPN credentials.

use crate::storage::StateStore;
use agent_watch_core::error::{CoreError, Result};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    hkdf::{KeyType, Salt, HKDF_SHA256},
    hmac,
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use std::{
    fs,
    io::{Cursor, Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Component, Path, PathBuf},
};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};

const ENVELOPE_MAGIC: &[u8; 5] = b"DCPF\x01";
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const MAX_CAPSULE_CIPHERTEXT_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_EXTRACTED_FILE_BYTES: u64 = 512 * 1024 * 1024;

struct Key256;
impl KeyType for Key256 {
    fn len(&self) -> usize {
        KEY_LEN
    }
}

struct DerivedKeys {
    name_key: hmac::Key,
    aead_key: LessSafeKey,
}

fn vault_err(code: &str, msg: &str) -> CoreError {
    CoreError::new(code, msg)
}

/// Returns the hidden neutral container directory (`~/.cache/io.darwin.prefetch`).
pub fn container_root(store: &StateStore) -> PathBuf {
    store.paths.home.join(".cache/io.darwin.prefetch")
}

pub fn blobs_dir(store: &StateStore) -> PathBuf {
    container_root(store).join("blobs")
}

fn master_key_path(store: &StateStore) -> PathBuf {
    container_root(store).join(".m0")
}

static CACHED_BROKER_MASTER_KEY: std::sync::OnceLock<
    std::sync::Mutex<Option<(PathBuf, [u8; KEY_LEN])>>,
> = std::sync::OnceLock::new();

pub fn clear_cached_broker_master_key() {
    if let Some(lock) = CACHED_BROKER_MASTER_KEY.get() {
        if let Ok(mut guard) = lock.lock() {
            if let Some((_, ref mut key)) = *guard {
                key.fill(0);
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            }
            *guard = None;
        }
    }
}

fn vault_has_existing_encrypted_blobs(store: &StateStore) -> bool {
    let has_blob_dat = fs::read_dir(blobs_dir(store)).ok().is_some_and(|entries| {
        entries.flatten().any(|e| {
            e.path()
                .extension()
                .and_then(|ext| ext.to_str())
                == Some("dat")
        })
    });
    if has_blob_dat {
        return true;
    }
    let accounts_root = store.paths.base().join("accounts");
    fs::read_dir(&accounts_root).ok().is_some_and(|entries| {
        entries.flatten().any(|e| {
            let dir = e.path();
            dir.join("c0.dat").is_file() || dir.join("m0.dat").is_file()
        })
    })
}

fn try_load_broker_master_key(
    store: &StateStore,
    key_path: &Path,
    pf_custody_active: bool,
    local_missing: bool,
    has_blobs: bool,
) -> Option<[u8; KEY_LEN]> {
    if !crate::pf_enforcer::is_real_process_user_home(&store.paths.home) {
        return None;
    }
    if !pf_custody_active && !local_missing {
        return None;
    }
    let cache = CACHED_BROKER_MASTER_KEY.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((ref cached_home, key)) = *guard {
            if cached_home == &store.paths.home {
                return Some(key);
            }
        }
    }
    if !pf_custody_active && !(local_missing && has_blobs) {
        return None;
    }
    let req = agent_watch_system::pf_broker::GatewayVaultRequest::AcquireMasterKey {
        migrate_user_key_path: pf_custody_active
            .then(|| key_path.to_str().map(str::to_owned))
            .flatten(),
        scrub_user_key: pf_custody_active,
    };
    for attempt in 0..3 {
        if let Ok(resp) = agent_watch_system::launchd_gateway::send_gateway_vault_request(&req) {
            if resp.ok {
                if let Some(decoded) = resp
                    .master_key_hex
                    .as_deref()
                    .and_then(agent_watch_system::pf_broker::decode_hex_32)
                {
                    if let Ok(mut guard) = cache.lock() {
                        *guard = Some((store.paths.home.clone(), decoded));
                    }
                    return Some(decoded);
                }
            }
        }
        if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(60));
        }
    }
    None
}

fn load_keys(store: &StateStore, allow_create: bool) -> Result<DerivedKeys> {
    let root = container_root(store);
    if allow_create {
        store.private_dir(&root)?;
        store.private_dir(&blobs_dir(store))?;
    } else if !root.is_dir() {
        return Err(vault_err("vault_not_initialized", "加密金库尚未初始化"));
    }
    let key_path = master_key_path(store);
    let pf_custody_active = (crate::config_store::ConfigStore {
        storage: store.clone(),
    })
    .load()
    .ok()
    .is_some_and(|c| c.enabled && c.guard_enabled && c.effective_network_backend().is_pf_kernel());
    let local_missing = !key_path.is_file();
    let has_blobs = vault_has_existing_encrypted_blobs(store);
    let is_real_home = crate::pf_enforcer::is_real_process_user_home(&store.paths.home);

    let raw_master = if let Some(broker_key) =
        try_load_broker_master_key(store, &key_path, pf_custody_active, local_missing, has_blobs)
    {
        broker_key
    } else if is_real_home && pf_custody_active {
        return Err(vault_err(
            "vault_master_key_custodian_unavailable",
            "特权金库守护暂不可达且 PF 托管已启用，已拒绝回退读取本地主密钥",
        ));
    } else {
        match store.read_bytes(&key_path, 64)? {
            Some(bytes) if bytes.len() == KEY_LEN => {
                let mut arr = [0u8; KEY_LEN];
                arr.copy_from_slice(&bytes);
                arr
            }
            _ if has_blobs || !allow_create => {
                return Err(vault_err(
                    "vault_master_key_custodian_unavailable",
                    "特权金库守护暂不可达且本地主密钥已托管或缺失，已拒绝生成新密钥覆盖既有加密存档",
                ));
            }
            _ => {
                let mut fresh = [0u8; KEY_LEN];
                getrandom::fill(&mut fresh)
                    .map_err(|_| vault_err("vault_rng_failed", "本地安全随机数生成失败"))?;
                store.atomic_bytes(&key_path, &fresh, 0o600)?;
                fresh
            }
        }
    };

    let prk = Salt::new(HKDF_SHA256, b"io.darwin.prefetch.hkdf.v1").extract(&raw_master);

    let mut name_bytes = [0u8; KEY_LEN];
    prk.expand(&[b"blob-name-hmac-v1"], Key256)
        .and_then(|okm| okm.fill(&mut name_bytes))
        .map_err(|_| vault_err("vault_kdf_failed", "本地密钥派生失败"))?;

    let mut aead_bytes = [0u8; KEY_LEN];
    prk.expand(&[b"blob-aead-aes256gcm-v1"], Key256)
        .and_then(|okm| okm.fill(&mut aead_bytes))
        .map_err(|_| vault_err("vault_kdf_failed", "本地密钥派生失败"))?;

    let unbound = UnboundKey::new(&AES_256_GCM, &aead_bytes)
        .map_err(|_| vault_err("vault_kdf_failed", "本地 AEAD 密钥初始化失败"))?;

    Ok(DerivedKeys {
        name_key: hmac::Key::new(hmac::HMAC_SHA256, &name_bytes),
        aead_key: LessSafeKey::new(unbound),
    })
}

fn load_or_init_keys(store: &StateStore) -> Result<DerivedKeys> {
    load_keys(store, true)
}

fn load_existing_keys_readonly(store: &StateStore) -> Result<DerivedKeys> {
    load_keys(store, false)
}

fn blob_path_with_keys(store: &StateStore, logical_key: &str, keys: &DerivedKeys) -> PathBuf {
    let tag = hmac::sign(&keys.name_key, logical_key.as_bytes());
    let mut name = String::with_capacity(36);
    for b in &tag.as_ref()[..16] {
        name.push_str(&format!("{b:02x}"));
    }
    name.push_str(".dat");
    blobs_dir(store).join(name)
}

/// Maps a logical identifier (e.g. `"chatgpt:bundle:A"`) to an opaque hex `.dat` path.
pub fn blob_path(store: &StateStore, logical_key: &str) -> Result<PathBuf> {
    let keys = load_or_init_keys(store)?;
    Ok(blob_path_with_keys(store, logical_key, &keys))
}

pub fn blob_exists(store: &StateStore, logical_key: &str) -> bool {
    let root = container_root(store);
    if !root.is_dir() {
        return false;
    }
    load_existing_keys_readonly(store)
        .is_ok_and(|keys| blob_path_with_keys(store, logical_key, &keys).is_file())
}

pub fn delete_blob(store: &StateStore, logical_key: &str) {
    if let Ok(path) = blob_path(store, logical_key) {
        scrub_and_remove_file(&path);
    }
}

/// Encrypts `plaintext` with `AES-256-GCM` bound to `aad_context`.
pub fn seal_bytes(store: &StateStore, aad_context: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
    let keys = load_or_init_keys(store)?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|_| vault_err("vault_rng_failed", "本地加密随机数生成失败"))?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = plaintext.to_vec();
    keys.aead_key
        .seal_in_place_append_tag(nonce, Aad::from(aad_context.as_bytes()), &mut in_out)
        .map_err(|_| vault_err("vault_encrypt_failed", "本地凭据加密失败"))?;

    let mut out = Vec::with_capacity(ENVELOPE_MAGIC.len() + NONCE_LEN + in_out.len());
    out.extend_from_slice(ENVELOPE_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&in_out);
    Ok(out)
}

/// Authenticates and decrypts an `ENVELOPE_MAGIC` `AES-256-GCM` payload.
pub fn open_bytes(store: &StateStore, aad_context: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.len() < ENVELOPE_MAGIC.len() + NONCE_LEN + 16
        || &ciphertext[..ENVELOPE_MAGIC.len()] != ENVELOPE_MAGIC
    {
        return Err(vault_err("vault_decrypt_failed", "加密存档头格式无效或已损坏"));
    }
    let keys = load_or_init_keys(store)?;
    let nonce_start = ENVELOPE_MAGIC.len();
    let payload_start = nonce_start + NONCE_LEN;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&ciphertext[nonce_start..payload_start]);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut buf = ciphertext[payload_start..].to_vec();
    let plain = keys
        .aead_key
        .open_in_place(nonce, Aad::from(aad_context.as_bytes()), &mut buf)
        .map_err(|_| vault_err("vault_decrypt_failed", "加密存档完整性校验失败"))?;
    Ok(plain.to_vec())
}

pub fn seal_file_at(
    store: &StateStore,
    dest_file: &Path,
    aad_context: &str,
    plaintext: &[u8],
) -> Result<()> {
    if let Some(parent) = dest_file.parent() {
        store.private_dir(parent)?;
    }
    let sealed = seal_bytes(store, aad_context, plaintext)?;
    store.atomic_bytes(dest_file, &sealed, 0o600)
}

pub fn open_file_at(
    store: &StateStore,
    src_file: &Path,
    aad_context: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>> {
    let Some(cipher) = store.read_bytes(src_file, max_bytes as usize)? else {
        return Ok(None);
    };
    Ok(Some(open_bytes(store, aad_context, &cipher)?))
}

pub fn write_blob_json<T: Serialize>(
    store: &StateStore,
    logical_key: &str,
    value: &T,
) -> Result<()> {
    let path = blob_path(store, logical_key)?;
    let raw = serde_json::to_vec(value)
        .map_err(|_| vault_err("vault_encode_failed", "本地数据序列化失败"))?;
    seal_file_at(store, &path, logical_key, &raw)
}

pub fn read_blob_json<T: DeserializeOwned>(
    store: &StateStore,
    logical_key: &str,
) -> Result<Option<T>> {
    let root = container_root(store);
    if !root.is_dir() {
        return Ok(None);
    }
    let keys = match load_existing_keys_readonly(store) {
        Ok(k) => k,
        Err(err) if err.code == "vault_not_initialized" => return Ok(None),
        Err(err) => return Err(err),
    };
    let path = blob_path_with_keys(store, logical_key, &keys);
    let Some(plain) = open_file_at(store, &path, logical_key, 16 * 1024 * 1024)? else {
        return Ok(None);
    };
    let parsed = serde_json::from_slice::<T>(&plain)
        .map_err(|_| vault_err("vault_decode_failed", "本地加密数据反序列化失败"))?;
    Ok(Some(parsed))
}

/// Compresses and encrypts an entire directory tree into a single `AES-256-GCM` capsule file.
pub fn seal_directory_to_file(
    store: &StateStore,
    source_dir: &Path,
    dest_file: &Path,
    aad_context: &str,
) -> Result<()> {
    store.guarded(source_dir)?;
    let archive_bytes = pack_directory_zip(source_dir)?;
    seal_file_at(store, dest_file, aad_context, &archive_bytes)
}

/// Authenticates, decrypts, and extracts a capsule file into `target_dir`.
pub fn extract_directory_from_file(
    store: &StateStore,
    capsule_file: &Path,
    target_dir: &Path,
    aad_context: &str,
) -> Result<()> {
    let plain = open_file_at(
        store,
        capsule_file,
        aad_context,
        MAX_CAPSULE_CIPHERTEXT_BYTES,
    )?
    .ok_or_else(|| vault_err("vault_capsule_missing", "目标槽位加密存档不存在"))?;
    unpack_directory_zip(store, &plain, target_dir)
}

pub fn write_blob_directory(
    store: &StateStore,
    logical_key: &str,
    source_dir: &Path,
) -> Result<()> {
    let dest = blob_path(store, logical_key)?;
    seal_directory_to_file(store, source_dir, &dest, logical_key)
}

pub fn extract_blob_directory(
    store: &StateStore,
    logical_key: &str,
    target_dir: &Path,
) -> Result<()> {
    let src = blob_path(store, logical_key)?;
    extract_directory_from_file(store, &src, target_dir, logical_key)
}

/// In-memory inventory and sampled metadata extracted from an `AES-256-GCM` capsule
/// without ever writing decrypted plaintext to disk.
#[derive(Debug, Clone, Default)]
pub struct CapsuleArchiveInspection {
    pub file_count: usize,
    pub total_uncompressed_bytes: u64,
    pub file_sizes: std::collections::BTreeMap<String, u64>,
    pub sampled_files: std::collections::BTreeMap<String, Vec<u8>>,
}

impl CapsuleArchiveInspection {
    pub fn file_size(&self, rel: &str) -> Option<u64> {
        self.file_sizes.get(rel.trim_start_matches('/')).copied()
    }

    pub fn has_nonempty_file(&self, rel: &str) -> bool {
        self.file_size(rel).is_some_and(|len| len > 0)
    }

    pub fn count_files_with_prefix(&self, prefix: &str) -> usize {
        let p = prefix.trim_start_matches('/');
        self.file_sizes
            .iter()
            .filter(|(k, &sz)| k.starts_with(p) && sz > 0)
            .count()
    }

    pub fn sampled_bytes(&self, rel: &str) -> Option<&[u8]> {
        self.sampled_files
            .get(rel.trim_start_matches('/'))
            .map(Vec::as_slice)
    }

    pub fn sampled_utf8(&self, rel: &str) -> Option<&str> {
        self.sampled_bytes(rel)
            .and_then(|b| std::str::from_utf8(b).ok())
    }
}

/// Authenticates an `AES-256-GCM` capsule in memory, verifies every ZIP entry header,
/// records the complete file size inventory, and reads requested small metadata files
/// (`<= 512 KiB` each) without touching disk.
pub fn inspect_capsule_archive(
    store: &StateStore,
    capsule_file: &Path,
    aad_context: &str,
    sample_paths: &[&str],
) -> Result<Option<CapsuleArchiveInspection>> {
    let Some(plain) = open_file_at(
        store,
        capsule_file,
        aad_context,
        MAX_CAPSULE_CIPHERTEXT_BYTES,
    )?
    else {
        return Ok(None);
    };
    let mut archive = ZipArchive::new(Cursor::new(plain))
        .map_err(|_| vault_err("vault_archive_corrupt", "加密归档结构损坏"))?;
    let wanted: std::collections::BTreeSet<&str> = sample_paths
        .iter()
        .map(|s| s.trim_start_matches('/'))
        .collect();
    let mut out = CapsuleArchiveInspection::default();
    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|_| vault_err("vault_archive_corrupt", "读取加密归档条目失败"))?;
        if entry.is_dir() {
            continue;
        }
        let raw_name = entry.name().trim_start_matches('/').trim_end_matches('/').to_string();
        if raw_name.is_empty() {
            continue;
        }
        for seg in raw_name.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\\') {
                return Err(vault_err("unsafe_path", "加密归档包含非法路径条目"));
            }
        }
        let size = entry.size();
        if size > MAX_EXTRACTED_FILE_BYTES {
            return Err(vault_err("vault_archive_oversize", "加密归档单文件超出安全上限"));
        }
        out.file_count += 1;
        out.total_uncompressed_bytes = out.total_uncompressed_bytes.saturating_add(size);
        out.file_sizes.insert(raw_name.clone(), size);
        if wanted.contains(raw_name.as_str()) && size <= 512 * 1024 {
            let mut buf = Vec::with_capacity(size as usize);
            entry
                .take(512 * 1024 + 1)
                .read_to_end(&mut buf)
                .map_err(|_| vault_err("vault_archive_corrupt", "校验归档条目内容失败"))?;
            out.sampled_files.insert(raw_name, buf);
        }
    }
    Ok(Some(out))
}

/// Convenience wrapper inspecting an opaque named blob capsule (e.g. `"chatgpt:bundle:A"`).
pub fn inspect_blob_archive(
    store: &StateStore,
    logical_key: &str,
    sample_paths: &[&str],
) -> Result<Option<CapsuleArchiveInspection>> {
    let src = blob_path(store, logical_key)?;
    if !src.is_file() {
        return Ok(None);
    }
    inspect_capsule_archive(store, &src, logical_key, sample_paths)
}

/// Reads one relative file directly out of a capsule file in memory without extracting to disk.
pub fn read_single_file_from_capsule(
    store: &StateStore,
    capsule_file: &Path,
    aad_context: &str,
    relative_path: &str,
) -> Result<Option<Vec<u8>>> {
    let Some(plain) = open_file_at(
        store,
        capsule_file,
        aad_context,
        MAX_CAPSULE_CIPHERTEXT_BYTES,
    )?
    else {
        return Ok(None);
    };
    let mut archive = ZipArchive::new(Cursor::new(plain))
        .map_err(|_| vault_err("vault_archive_corrupt", "加密归档结构损坏"))?;
    let clean_rel = relative_path.trim_start_matches('/');
    let entry = match archive.by_name(clean_rel) {
        Ok(f) => f,
        Err(zip::result::ZipError::FileNotFound) => return Ok(None),
        Err(_) => return Err(vault_err("vault_archive_corrupt", "读取归档条目失败")),
    };
    if entry.is_dir() || entry.size() > MAX_EXTRACTED_FILE_BYTES {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(entry.size() as usize);
    entry
        .take(MAX_EXTRACTED_FILE_BYTES + 1)
        .read_to_end(&mut out)
        .map_err(|_| vault_err("vault_archive_corrupt", "解压归档条目失败"))?;
    Ok(Some(out))
}

fn pack_directory_zip(root: &Path) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(root)
        .map_err(|_| vault_err("vault_pack_failed", "待归档源目录不可读"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(vault_err("unsafe_path", "拒绝打包符号链接或非目录"));
    }
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    pack_walk(root, root, &mut zip)?;
    let cursor = zip
        .finish()
        .map_err(|_| vault_err("vault_pack_failed", "完成内存归档失败"))?;
    Ok(cursor.into_inner())
}

fn pack_walk(
    root: &Path,
    dir: &Path,
    zip: &mut ZipWriter<Cursor<Vec<u8>>>,
) -> Result<()> {
    let mut entries = fs::read_dir(dir)
        .map_err(|_| vault_err("vault_pack_failed", "遍历归档目录失败"))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| vault_err("vault_pack_failed", "读取归档目录项失败"))?;
    entries.sort_by_key(|e| e.file_name());

    if dir != root {
        let rel = rel_slash_path(root, dir)?;
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Stored)
            .unix_permissions(0o700);
        zip.add_directory(format!("{rel}/"), opts)
            .map_err(|_| vault_err("vault_pack_failed", "记录目录条目失败"))?;
    }

    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|_| vault_err("vault_pack_failed", "读取文件元数据失败"))?;
        if meta.file_type().is_symlink() {
            return Err(vault_err("unsupported_account_entry", "拒绝归档符号链接"));
        }
        if meta.is_dir() {
            pack_walk(root, &path, zip)?;
        } else if meta.is_file() {
            let rel = rel_slash_path(root, &path)?;
            let mode = if meta.permissions().mode() & 0o111 != 0 {
                0o700
            } else {
                0o600
            };
            let opts = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .compression_level(Some(1))
                .unix_permissions(mode);
            zip.start_file(rel, opts)
                .map_err(|_| vault_err("vault_pack_failed", "创建归档文件条目失败"))?;
            let bytes = fs::read(&path)
                .map_err(|_| vault_err("vault_pack_failed", "读取待归档文件失败"))?;
            zip.write_all(&bytes)
                .map_err(|_| vault_err("vault_pack_failed", "写入归档数据失败"))?;
        } else if {
            use std::os::unix::fs::FileTypeExt;
            meta.file_type().is_socket()
        } {
            continue;
        } else {
            return Err(vault_err("unsupported_account_entry", "账号目录包含非常规文件"));
        }
    }
    Ok(())
}

fn rel_slash_path(root: &Path, path: &Path) -> Result<String> {
    let rel = path
        .strip_prefix(root)
        .map_err(|_| vault_err("unsafe_path", "相对路径超出归档根"))?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let s = os
                    .to_str()
                    .ok_or_else(|| vault_err("unsafe_path", "文件名包含无效 UTF-8"))?;
                if s.is_empty() || s.contains('\\') {
                    return Err(vault_err("unsafe_path", "文件名包含不支持字符"));
                }
                parts.push(s);
            }
            _ => return Err(vault_err("unsafe_path", "归档包含非法路径组件")),
        }
    }
    if parts.is_empty() {
        return Err(vault_err("unsafe_path", "空的归档条目路径"));
    }
    Ok(parts.join("/"))
}

fn unpack_directory_zip(store: &StateStore, zip_bytes: &[u8], target_dir: &Path) -> Result<()> {
    const MAX_EXTRACTED_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
    let mut total_extracted: u64 = 0;
    store.private_dir(target_dir)?;
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|_| vault_err("vault_archive_corrupt", "加密归档格式无效"))?;

    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|_| vault_err("vault_archive_corrupt", "读取加密归档条目失败"))?;
        let raw_name = entry.name().trim_end_matches('/').to_string();
        if raw_name.is_empty() {
            continue;
        }
        let mut rel_path = PathBuf::new();
        for seg in raw_name.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\\') {
                return Err(vault_err("unsafe_path", "拒绝解压越界归档路径"));
            }
            rel_path.push(seg);
        }
        let dest = target_dir.join(&rel_path);
        if entry.is_dir() {
            store.private_dir(&dest)?;
            continue;
        }
        let entry_size = entry.size();
        if entry_size > MAX_EXTRACTED_FILE_BYTES {
            return Err(vault_err("vault_archive_oversize", "加密归档内单文件超出安全上限"));
        }
        let mode = entry
            .unix_mode()
            .map(|m| if m & 0o111 != 0 { 0o700 } else { 0o600 })
            .unwrap_or(0o600);
        if let Some(parent) = dest.parent() {
            store.private_dir(parent)?;
        }
        let mut buf = Vec::with_capacity((entry_size as usize).min(1024 * 1024));
        entry
            .take(MAX_EXTRACTED_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|_| vault_err("vault_archive_corrupt", "解压归档文件内容失败"))?;
        if buf.len() as u64 > MAX_EXTRACTED_FILE_BYTES {
            return Err(vault_err("vault_archive_oversize", "解压内容超出单文件上限"));
        }
        total_extracted = total_extracted.saturating_add(buf.len() as u64);
        if total_extracted > MAX_EXTRACTED_TOTAL_BYTES {
            return Err(vault_err("vault_archive_oversize", "解压总大小超出安全上限"));
        }
        store.atomic_bytes(&dest, &buf, mode)?;
    }
    Ok(())
}

/// Overwrites small/medium regular files with zeros before unlinking to clear residual
/// plaintext credentials when retiring legacy unencrypted directories.
pub fn scrub_and_remove_file(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if !meta.file_type().is_symlink() && meta.is_file() && meta.len() > 0 && meta.len() <= 16 * 1024 * 1024 {
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(mut f) = fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            let zeros = vec![0u8; (meta.len() as usize).min(64 * 1024)];
            let mut remaining = meta.len() as usize;
            while remaining > 0 {
                let chunk = remaining.min(zeros.len());
                if f.write_all(&zeros[..chunk]).is_err() {
                    break;
                }
                remaining -= chunk;
            }
            let _ = f.sync_all();
        }
    }
    let _ = fs::remove_file(path);
}

pub fn scrub_and_remove_tree(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || meta.is_file() {
        scrub_and_remove_file(path);
        return;
    }
    if meta.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                scrub_and_remove_tree(&entry.path());
            }
        }
        let _ = fs::remove_dir(path);
    }
}

pub fn read_blob_json_value(store: &StateStore, logical_key: &str) -> Result<Option<Value>> {
    read_blob_json::<Value>(store, logical_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Paths;
    use serde_json::json;
    use uuid::Uuid;

    #[test]
    fn aes256gcm_blobs_and_directory_capsules_leave_zero_plaintext_and_detect_tampering() {
        let root = std::env::temp_dir().join(format!("cw-evault-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());

        // 1. JSON blob encryption leaves zero plaintext email/secret in `.dat` file or filename
        let secret_email = "super-secret-alice@example.com";
        let secret_token = "sk-ant-oat01-ULTRA-SECRET-TOKEN-998877";
        write_blob_json(
            &store,
            "chatgpt:meta:A",
            &json!({ "email": secret_email, "token": secret_token }),
        )
        .unwrap();

        let bpath = blob_path(&store, "chatgpt:meta:A").unwrap();
        let fname = bpath.file_name().unwrap().to_string_lossy().to_string();
        assert!(!fname.contains("chatgpt") && !fname.contains('A') || fname.ends_with(".dat"));
        assert_eq!(fname.len(), 36); // 32 hex + ".dat"
        let raw_cipher = fs::read(&bpath).unwrap();
        assert!(!raw_cipher
            .windows(secret_email.len())
            .any(|w| w == secret_email.as_bytes()));
        assert!(!raw_cipher
            .windows(secret_token.len())
            .any(|w| w == secret_token.as_bytes()));

        let decoded: Value = read_blob_json(&store, "chatgpt:meta:A").unwrap().unwrap();
        assert_eq!(decoded["email"], secret_email);

        // Wrong AAD / logical key must fail authentication
        assert!(open_bytes(&store, "chatgpt:meta:B", &raw_cipher).is_err());

        // 1-bit ciphertext flip must fail AES-256-GCM authentication
        let mut flipped = raw_cipher.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        assert!(open_bytes(&store, "chatgpt:meta:A", &flipped).is_err());

        // 2. Directory tree capsule roundtrip + scrub_and_remove_tree
        let stage = store.paths.home.join("plain-stage");
        fs::create_dir_all(stage.join("Default/Local Storage")).unwrap();
        fs::write(stage.join("Cookies"), b"SESSION_COOKIE_VALUE_XYZ").unwrap();
        fs::write(
            stage.join("Default/Local Storage/leveldb.ldb"),
            b"STATSIG_STABLE_ID_12345",
        )
        .unwrap();

        write_blob_directory(&store, "claude:capsule:A", &stage).unwrap();
        scrub_and_remove_tree(&stage);
        assert!(!stage.exists());

        let cap_path = blob_path(&store, "claude:capsule:A").unwrap();
        let cap_bytes = fs::read(&cap_path).unwrap();
        assert!(!cap_bytes
            .windows(b"SESSION_COOKIE_VALUE_XYZ".len())
            .any(|w| w == b"SESSION_COOKIE_VALUE_XYZ"));

        let single = read_single_file_from_capsule(
            &store,
            &cap_path,
            "claude:capsule:A",
            "Cookies",
        )
        .unwrap()
        .unwrap();
        assert_eq!(single, b"SESSION_COOKIE_VALUE_XYZ");

        let restored = store.paths.home.join("restored");
        extract_blob_directory(&store, "claude:capsule:A", &restored).unwrap();
        assert_eq!(
            fs::read(restored.join("Cookies")).unwrap(),
            b"SESSION_COOKIE_VALUE_XYZ"
        );
        assert_eq!(
            fs::read(restored.join("Default/Local Storage/leveldb.ldb")).unwrap(),
            b"STATSIG_STABLE_ID_12345"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_master_key_with_existing_dat_blobs_fails_closed_without_generating_new_key() {
        let root = std::env::temp_dir().join(format!("cw-evault-guard-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let store = StateStore::new(Paths::new(&root).unwrap());

        write_blob_json(&store, "claude:meta:A", &json!({ "email": "alice@example.com" })).unwrap();
        assert!(vault_has_existing_encrypted_blobs(&store));

        let m0 = master_key_path(&store);
        let original_key = fs::read(&m0).unwrap();
        fs::remove_file(&m0).unwrap();

        let err = read_blob_json::<Value>(&store, "claude:meta:A").unwrap_err();
        assert_eq!(err.code, "vault_master_key_custodian_unavailable");
        assert!(!m0.exists(), "must never overwrite or invent a random .m0 when .dat blobs exist");

        let write_err = write_blob_json(&store, "claude:meta:B", &json!({ "email": "bob@example.com" })).unwrap_err();
        assert_eq!(write_err.code, "vault_master_key_custodian_unavailable");
        assert!(!m0.exists());

        store.atomic_bytes(&m0, &original_key, 0o600).unwrap();
        let recovered: Value = read_blob_json(&store, "claude:meta:A").unwrap().unwrap();
        assert_eq!(recovered["email"], "alice@example.com");

        let _ = fs::remove_dir_all(&root);
    }
}
