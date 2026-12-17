use crate::providers::{resolve_external_ref, validate_external_ref, REF_PREFIX};
use aho_corasick::{AhoCorasick, MatchKind};
use argon2::Argon2;
use base64::{
    engine::general_purpose::{
        STANDARD as B64, STANDARD_NO_PAD as B64_NO_PAD, URL_SAFE as B64_URL,
        URL_SAFE_NO_PAD as B64_URL_NO_PAD,
    },
    Engine as _,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

#[derive(Serialize, Deserialize)]
struct VaultBlob {
    v: u8,
    salt: String,
    nonce: String,
    ct: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    updated_at: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct RouteConfig {
    pub target: String,
    pub headers: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Eq)]
struct VaultStamp {
    modified: Option<SystemTime>,
    len: u64,
}

#[derive(Clone, PartialEq, Eq)]
struct ZeroizingBytes(Zeroizing<Vec<u8>>);

impl std::hash::Hash for ZeroizingBytes {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.as_slice().hash(state);
    }
}

impl std::borrow::Borrow<[u8]> for ZeroizingBytes {
    fn borrow(&self) -> &[u8] {
        self.0.as_slice()
    }
}

struct CachedRedactor {
    matcher: AhoCorasick,
    replacements: Vec<Vec<u8>>,
    max_pattern_len: usize,
    prefixes: HashSet<ZeroizingBytes>,
}

struct CachedVault {
    stamp: VaultStamp,
    secrets: BTreeMap<String, Zeroizing<String>>,
    updated_at: Option<u64>,
    redactor: Option<Arc<CachedRedactor>>,
}

struct CachedRoutes {
    stamp: VaultStamp,
    routes: Arc<HashMap<String, RouteConfig>>,
}

#[derive(Clone)]
pub struct SecretStore {
    pub vault_dir: PathBuf,
    vault_file: PathBuf,
    key_file: PathBuf,
    routes_file: PathBuf,
    passphrase: Option<Zeroizing<String>>,
    cache: Arc<Mutex<Option<CachedVault>>>,
    external_cache: Arc<Mutex<BTreeMap<String, Zeroizing<String>>>>,
    rebuild_lock: Arc<Mutex<()>>,
    routes_cache: Arc<Mutex<Option<CachedRoutes>>>,
}

impl SecretStore {
    pub fn new(vault_dir: Option<PathBuf>, passphrase: Option<String>) -> Self {
        let dir = vault_dir
            .or_else(|| {
                std::env::var_os("AGENT_VAULT_DIR")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| {
                dirs::home_dir()
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join(".agent-vault")
            });
        Self {
            vault_file: dir.join("vault.enc"),
            key_file: dir.join("master.key"),
            routes_file: dir.join("routes.json"),
            vault_dir: dir,
            passphrase: passphrase.map(Zeroizing::new),
            cache: Arc::new(Mutex::new(None)),
            external_cache: Arc::new(Mutex::new(BTreeMap::new())),
            rebuild_lock: Arc::new(Mutex::new(())),
            routes_cache: Arc::new(Mutex::new(None)),
        }
    }

    fn ensure_dir(&self) -> Result<(), String> {
        if let Ok(meta) = fs::symlink_metadata(&self.vault_dir) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Refusing to use symlink as vault directory: {}",
                    self.vault_dir.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "Vault path exists and is not a directory: {}",
                    self.vault_dir.display()
                ));
            }
        }
        fs::create_dir_all(&self.vault_dir).map_err(|e| e.to_string())?;
        let meta = fs::symlink_metadata(&self.vault_dir).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "Refusing to use symlink as vault directory: {}",
                self.vault_dir.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.vault_dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn master_secret(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        if let Some(ref p) = self.passphrase {
            return Ok(Zeroizing::new(p.as_bytes().to_vec()));
        }
        if let Ok(env_key) = std::env::var("AGENT_VAULT_KEY") {
            if !env_key.is_empty() {
                return Ok(Zeroizing::new(env_key.into_bytes()));
            }
        }
        self.ensure_dir()?;
        if !self.key_file.is_file() {
            let mut raw = Zeroizing::new([0u8; 32]);
            rand::thread_rng().fill_bytes(&mut *raw);
            let encoded = Zeroizing::new(B64.encode(*raw));
            atomic_write_private(&self.key_file, encoded.as_bytes())?;
        }
        let mut bytes = Zeroizing::new(fs::read(&self.key_file).map_err(|e| e.to_string())?);
        bytes.retain(|b| !b.is_ascii_whitespace());
        Ok(bytes)
    }

    fn derive_key(&self, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
        let master = self.master_secret()?;
        let mut out = Zeroizing::new([0u8; 32]);
        Argon2::default()
            .hash_password_into(&master, salt, &mut *out)
            .map_err(|e| format!("Key derivation failed: {}", e))?;
        Ok(out)
    }

    fn vault_stamp(&self) -> Result<VaultStamp, String> {
        let meta = fs::metadata(&self.vault_file).map_err(|e| e.to_string())?;
        Ok(VaultStamp {
            modified: meta.modified().ok(),
            len: meta.len(),
        })
    }

    fn try_use_cache<F, R>(&self, f: F) -> Result<Result<R, F>, String>
    where
        F: FnOnce(Option<&CachedVault>) -> R,
    {
        if !self.vault_file.is_file() {
            let mut guard = self
                .cache
                .lock()
                .map_err(|_| "Vault cache lock poisoned".to_string())?;
            *guard = None;
            return Ok(Ok(f(None)));
        }

        let stamp = self.vault_stamp()?;
        let guard = self
            .cache
            .lock()
            .map_err(|_| "Vault cache lock poisoned".to_string())?;
        if let Some(ref cached) = *guard {
            if cached.stamp == stamp {
                return Ok(Ok(f(Some(cached))));
            }
        }
        Ok(Err(f))
    }

    fn ensure_cache<F, R>(&self, f: F) -> Result<R, String>
    where
        F: FnOnce(Option<&CachedVault>) -> R,
    {
        let f = match self.try_use_cache(f)? {
            Ok(res) => return Ok(res),
            Err(f) => f,
        };

        let _rebuild_guard = self
            .rebuild_lock
            .lock()
            .map_err(|_| "Vault rebuild lock poisoned".to_string())?;

        let f = match self.try_use_cache(f)? {
            Ok(res) => return Ok(res),
            Err(f) => f,
        };

        let stamp = self.vault_stamp()?;

        let raw = fs::read_to_string(&self.vault_file).map_err(|e| e.to_string())?;
        let blob: VaultBlob = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        if blob.v != 1 {
            return Err(format!("Unsupported vault version: {}", blob.v));
        }
        let salt = B64.decode(&blob.salt).map_err(|e| e.to_string())?;
        let nonce_bytes = B64.decode(&blob.nonce).map_err(|e| e.to_string())?;
        let ct = B64.decode(&blob.ct).map_err(|e| e.to_string())?;

        if nonce_bytes.len() != 24 {
            return Err("Invalid nonce length in vault".into());
        }
        let key = self.derive_key(&salt)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&*key).map_err(|e| e.to_string())?;
        let nonce = XNonce::from_slice(&nonce_bytes);
        let pt = Zeroizing::new(
            cipher
                .decrypt(nonce, ct.as_ref())
                .map_err(|_| "Vault decryption/authentication failed".to_string())?,
        );
        let map: BTreeMap<String, String> =
            serde_json::from_slice(&pt).map_err(|e| e.to_string())?;
        let secrets: BTreeMap<String, Zeroizing<String>> = map
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v)))
            .collect();
        let redactor = build_redactor(&secrets)?;

        let mut guard = self
            .cache
            .lock()
            .map_err(|_| "Vault cache lock poisoned".to_string())?;
        *guard = Some(CachedVault {
            stamp,
            secrets,
            updated_at: blob.updated_at,
            redactor,
        });
        Ok(f(guard.as_ref()))
    }

    fn load_all(&self) -> Result<BTreeMap<String, Zeroizing<String>>, String> {
        self.ensure_cache(|cached| cached.map(|c| c.secrets.clone()).unwrap_or_default())
    }

    pub fn vault_updated_at(&self) -> Result<Option<u64>, String> {
        self.ensure_cache(|cached| cached.and_then(|c| c.updated_at))
    }

    fn save_all(&self, data: &BTreeMap<String, Zeroizing<String>>) -> Result<(), String> {
        self.ensure_dir()?;
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut salt);
        rand::thread_rng().fill_bytes(&mut nonce_bytes);

        let key = self.derive_key(&salt)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&*key).map_err(|e| e.to_string())?;
        let plain_map: BTreeMap<&str, &str> =
            data.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let pt = Zeroizing::new(serde_json::to_vec(&plain_map).map_err(|e| e.to_string())?);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let ct = cipher
            .encrypt(nonce, pt.as_ref())
            .map_err(|e| format!("Encryption error: {}", e))?;

        let updated_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let blob = VaultBlob {
            v: 1,
            salt: B64.encode(salt),
            nonce: B64.encode(nonce_bytes),
            ct: B64.encode(ct),
            updated_at: Some(updated_at),
        };
        let serialized = serde_json::to_string_pretty(&blob).map_err(|e| e.to_string())? + "\n";
        atomic_write_private(&self.vault_file, serialized.as_bytes())?;

        let redactor = build_redactor(data)?;
        if let Ok(mut guard) = self.cache.lock() {
            *guard = self.vault_stamp().ok().map(|stamp| CachedVault {
                stamp,
                secrets: data.clone(),
                updated_at: Some(updated_at),
                redactor,
            });
        }
        Ok(())
    }

    pub fn set_secret(&self, name: &str, value: &str) -> Result<(), String> {
        validate_secret_name(name)?;
        if let Ok(mut guard) = self.external_cache.lock() {
            guard.remove(name);
        }
        let mut data = self.load_all()?;
        data.insert(name.to_string(), Zeroizing::new(value.to_string()));
        self.save_all(&data)
    }

    pub fn set_ref(&self, name: &str, uri: &str) -> Result<(), String> {
        validate_secret_name(name)?;
        validate_external_ref(uri)?;
        if let Ok(mut guard) = self.external_cache.lock() {
            guard.remove(name);
        }
        let mut data = self.load_all()?;
        data.insert(
            name.to_string(),
            Zeroizing::new(format!("{}{}", REF_PREFIX, uri)),
        );
        self.save_all(&data)
    }

    pub fn register_ephemeral_secret(&self, name: &str, value: Zeroizing<String>) {
        if let Ok(mut guard) = self.external_cache.lock() {
            guard.insert(name.to_string(), value);
        }
    }

    pub fn set_secrets<S: AsRef<str>>(&self, entries: &[(String, S)]) -> Result<(), String> {
        for (name, _) in entries {
            validate_secret_name(name)?;
        }
        let mut data = self.load_all()?;
        for (name, value) in entries {
            data.insert(name.clone(), Zeroizing::new(value.as_ref().to_string()));
        }
        self.save_all(&data)
    }

    pub fn get_secret(&self, name: &str) -> Result<Option<Zeroizing<String>>, String> {
        let raw = self.ensure_cache(|cached| cached.and_then(|c| c.secrets.get(name).cloned()))?;
        let Some(val) = raw else {
            return Ok(None);
        };
        let Some(uri) = val.strip_prefix(REF_PREFIX) else {
            return Ok(Some(val));
        };
        if let Ok(guard) = self.external_cache.lock() {
            if let Some(cached_val) = guard.get(name) {
                return Ok(Some(cached_val.clone()));
            }
        }
        let resolved = resolve_external_ref(uri)?;
        if let Ok(mut guard) = self.external_cache.lock() {
            guard.insert(name.to_string(), resolved.clone());
        }
        Ok(Some(resolved))
    }

    pub fn delete_secret(&self, name: &str) -> Result<bool, String> {
        if let Ok(mut guard) = self.external_cache.lock() {
            guard.remove(name);
        }
        let mut data = self.load_all()?;
        let existed = data.remove(name).is_some();
        if existed {
            self.save_all(&data)?;
        }
        Ok(existed)
    }

    pub fn list_secrets(&self) -> Result<Vec<(String, String)>, String> {
        self.ensure_cache(|cached| {
            let Some(c) = cached else {
                return Vec::new();
            };
            let mut out = Vec::with_capacity(c.secrets.len());
            for (k, v) in &c.secrets {
                let preview = if let Some(uri) = v.strip_prefix(REF_PREFIX) {
                    format!("ref -> {}", uri)
                } else if v.chars().count() > 6 {
                    format!("{}****", v.chars().take(4).collect::<String>())
                } else {
                    "****".to_string()
                };
                out.push((k.clone(), preview));
            }
            out
        })
    }

    fn effective_redactor(&self) -> Result<Option<Arc<CachedRedactor>>, String> {
        let ext = self
            .external_cache
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        if ext.is_empty() {
            return self.ensure_cache(|cached| cached.and_then(|c| c.redactor.clone()));
        }
        let mut merged: BTreeMap<String, Zeroizing<String>> = self
            .load_all()?
            .into_iter()
            .filter(|(_, v)| !v.starts_with(REF_PREFIX))
            .collect();
        for (k, v) in ext {
            merged.insert(k, v);
        }
        build_redactor(&merged)
    }

    /// Redact raw, Base64-encoded (standard, no-pad, URL-safe), and URL-encoded forms of every stored secret in a single O(N) pass.
    pub fn redact_bytes(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        if data.is_empty() {
            return Ok(Vec::new());
        }
        let redactor = self.effective_redactor()?;
        Ok(match redactor {
            Some(r) => r.matcher.replace_all_bytes(data, &r.replacements),
            None => data.to_vec(),
        })
    }

    /// Create a bounded-memory streaming redactor that handles secrets spanning chunk boundaries.
    pub fn streaming_redactor(&self) -> Result<StreamingRedactor, String> {
        let redactor = self.effective_redactor()?;
        Ok(StreamingRedactor::new(redactor))
    }

    /// Redact raw, Base64-encoded, and URL-encoded forms of every stored secret in UTF-8 text.
    pub fn redact_text(&self, text: &str) -> Result<String, String> {
        let bytes = self.redact_bytes(text.as_bytes())?;
        String::from_utf8(bytes).map_err(|e| e.to_string())
    }

    fn ensure_routes_cache(&self) -> Result<Arc<HashMap<String, RouteConfig>>, String> {
        if !self.routes_file.is_file() {
            let mut guard = self
                .routes_cache
                .lock()
                .map_err(|_| "Routes cache lock poisoned".to_string())?;
            *guard = None;
            return Ok(Arc::new(HashMap::new()));
        }
        let meta = fs::metadata(&self.routes_file).map_err(|e| e.to_string())?;
        let stamp = VaultStamp {
            modified: meta.modified().ok(),
            len: meta.len(),
        };
        {
            let guard = self
                .routes_cache
                .lock()
                .map_err(|_| "Routes cache lock poisoned".to_string())?;
            if let Some(ref cached) = *guard {
                if cached.stamp == stamp {
                    return Ok(Arc::clone(&cached.routes));
                }
            }
        }
        let raw = fs::read_to_string(&self.routes_file).map_err(|e| e.to_string())?;
        let map: HashMap<String, RouteConfig> =
            serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let routes = Arc::new(map);
        let mut guard = self
            .routes_cache
            .lock()
            .map_err(|_| "Routes cache lock poisoned".to_string())?;
        *guard = Some(CachedRoutes {
            stamp,
            routes: Arc::clone(&routes),
        });
        Ok(routes)
    }

    fn write_routes(&self, routes: &HashMap<String, RouteConfig>) -> Result<(), String> {
        let text = serde_json::to_string_pretty(routes).map_err(|e| e.to_string())? + "\n";
        atomic_write_private(&self.routes_file, text.as_bytes())?;
        if let Ok(meta) = fs::metadata(&self.routes_file) {
            let stamp = VaultStamp {
                modified: meta.modified().ok(),
                len: meta.len(),
            };
            if let Ok(mut guard) = self.routes_cache.lock() {
                *guard = Some(CachedRoutes {
                    stamp,
                    routes: Arc::new(routes.clone()),
                });
            }
        }
        Ok(())
    }

    pub fn load_routes(&self) -> Result<Arc<HashMap<String, RouteConfig>>, String> {
        self.ensure_routes_cache()
    }

    pub fn get_route(&self, name: &str) -> Result<Option<RouteConfig>, String> {
        let routes = self.ensure_routes_cache()?;
        Ok(routes.get(name).cloned())
    }

    pub fn save_route(
        &self,
        name: &str,
        target_base: &str,
        headers: BTreeMap<String, String>,
        allow_insecure_http: bool,
    ) -> Result<(), String> {
        validate_route_name(name)?;
        validate_upstream_url(target_base, allow_insecure_http)?;
        self.ensure_dir()?;
        let mut routes = (*self.load_routes()?).clone();
        routes.insert(
            name.to_string(),
            RouteConfig {
                target: target_base.trim_end_matches('/').to_string(),
                headers,
            },
        );
        self.write_routes(&routes)
    }

    pub fn delete_route(&self, name: &str) -> Result<bool, String> {
        let mut routes = (*self.load_routes()?).clone();
        let existed = routes.remove(name).is_some();
        if existed {
            self.write_routes(&routes)?;
        }
        Ok(existed)
    }
}

fn build_redactor(
    secrets: &BTreeMap<String, Zeroizing<String>>,
) -> Result<Option<Arc<CachedRedactor>>, String> {
    let mut pairs: Vec<(&String, &Zeroizing<String>)> = secrets
        .iter()
        .filter(|(_, v)| !v.starts_with(REF_PREFIX))
        .collect();
    pairs.sort_by_key(|a| std::cmp::Reverse(a.1.len()));

    let mut seen: HashSet<ZeroizingBytes> = HashSet::new();
    let mut patterns: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    let mut replacements: Vec<Vec<u8>> = Vec::new();

    let mut push_variant = |pat: &[u8], tag: &[u8]| {
        if !pat.is_empty() {
            let z_pat = Zeroizing::new(pat.to_vec());
            if seen.insert(ZeroizingBytes(z_pat.clone())) {
                patterns.push(z_pat);
                replacements.push(tag.to_vec());
            }
        }
    };

    for (name, val) in pairs {
        if val.len() < 4 {
            continue;
        }
        let tag = format!("[REDACTED:{}]", name);
        let tag_bytes = tag.as_bytes();
        push_variant(val.as_bytes(), tag_bytes);

        for engine in [&B64, &B64_URL, &B64_NO_PAD, &B64_URL_NO_PAD] {
            let encoded = Zeroizing::new(engine.encode(val.as_bytes()));
            if encoded.len() >= 6 {
                push_variant(encoded.as_bytes(), tag_bytes);
            }
        }

        for upper in [true, false] {
            let urlenc = Zeroizing::new(percent_encode(val.as_str(), upper));
            if urlenc.as_str() != val.as_str() {
                push_variant(urlenc.as_bytes(), tag_bytes);
            }
        }
    }

    if patterns.is_empty() {
        return Ok(None);
    }

    let max_pattern_len = patterns.iter().map(|p| p.len()).max().unwrap_or(0);
    let mut prefixes: HashSet<ZeroizingBytes> = HashSet::new();
    for pat in &patterns {
        for len in 1..pat.len() {
            let slice = &pat[..len];
            if !prefixes.contains(slice) {
                prefixes.insert(ZeroizingBytes(Zeroizing::new(slice.to_vec())));
            }
        }
    }
    let matcher = AhoCorasick::builder()
        .match_kind(MatchKind::LeftmostLongest)
        .build(patterns.iter().map(|p| p.as_slice()))
        .map_err(|e| format!("Failed to build redactor automaton: {}", e))?;

    Ok(Some(Arc::new(CachedRedactor {
        matcher,
        replacements,
        max_pattern_len,
        prefixes,
    })))
}

pub struct StreamingRedactor {
    redactor: Option<Arc<CachedRedactor>>,
    buf: Zeroizing<Vec<u8>>,
}

impl StreamingRedactor {
    fn new(redactor: Option<Arc<CachedRedactor>>) -> Self {
        Self {
            redactor,
            buf: Zeroizing::new(Vec::new()),
        }
    }

    pub fn feed(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        out.clear();
        if chunk.is_empty() {
            return;
        }
        let Some(ref r) = self.redactor else {
            out.extend_from_slice(chunk);
            return;
        };
        self.buf.extend_from_slice(chunk);
        let max_check = self.buf.len().min(r.max_pattern_len.saturating_sub(1));
        let mut tail_retain = 0;
        for len in (1..=max_check).rev() {
            let start = self.buf.len() - len;
            if r.prefixes.contains(&self.buf[start..]) {
                tail_retain = len;
                break;
            }
        }
        let safe_end = self.buf.len() - tail_retain;
        if safe_end == 0 {
            return;
        }
        let mut last = 0;
        for m in r.matcher.find_iter(&self.buf[..]) {
            if m.start() >= safe_end {
                break;
            }
            out.extend_from_slice(&self.buf[last..m.start()]);
            out.extend_from_slice(&r.replacements[m.pattern()]);
            last = m.end();
        }
        let emit_until = safe_end.max(last);
        if emit_until > last {
            out.extend_from_slice(&self.buf[last..emit_until]);
            last = emit_until;
        }
        if last > 0 {
            let rem = self.buf.len() - last;
            self.buf.copy_within(last.., 0);
            self.buf[rem..].zeroize();
            self.buf.truncate(rem);
        }
    }

    pub fn finish(&mut self, out: &mut Vec<u8>) {
        out.clear();
        if self.buf.is_empty() {
            return;
        }
        match self.redactor {
            Some(ref r) => {
                *out = r.matcher.replace_all_bytes(&self.buf, &r.replacements);
            }
            None => {
                out.extend_from_slice(&self.buf);
            }
        }
        self.buf.zeroize();
        self.buf.clear();
    }
}

/// Render `{{SECRET:NAME}}` placeholders in a template string non-recursively.
pub fn render_secret_template(
    tpl: &str,
    context: &str,
    store: &SecretStore,
    allowed_secrets: Option<&HashSet<String>>,
) -> Result<Zeroizing<String>, String> {
    render_secret_template_with(tpl, context, store, allowed_secrets, |s, out| {
        out.push_str(s);
    })
}

/// Render `{{SECRET:NAME}}` placeholders in a single pass with a custom value writer.
pub fn render_secret_template_with<F>(
    tpl: &str,
    context: &str,
    store: &SecretStore,
    allowed_secrets: Option<&HashSet<String>>,
    mut write_val: F,
) -> Result<Zeroizing<String>, String>
where
    F: FnMut(&str, &mut String),
{
    let mut out = Zeroizing::new(String::with_capacity(tpl.len()));
    let mut cursor = 0;
    while let Some(rel_start) = tpl[cursor..].find("{{SECRET:") {
        let start = cursor + rel_start;
        out.push_str(&tpl[cursor..start]);
        let after = &tpl[start + 9..];
        let Some(end) = after.find("}}") else {
            return Err(format!(
                "Malformed secret placeholder in {}: missing closing '}}}}'",
                context
            ));
        };
        let sec_name = &after[..end];
        if let Some(allowed) = allowed_secrets {
            if !allowed.contains(sec_name) {
                return Err(format!(
                    "Secret '{}' is not allowed by --allow-secrets",
                    sec_name
                ));
            }
        }
        let secret = store
            .get_secret(sec_name)?
            .ok_or_else(|| format!("Secret '{}' not found in vault", sec_name))?;
        write_val(secret.as_str(), &mut out);
        cursor = start + 9 + end + 2;
    }
    out.push_str(&tpl[cursor..]);
    Ok(out)
}

/// Parse KEY=VALUE pairs from `.env` / `.env.vault` content.
pub fn parse_env_content(content: &str) -> Result<Vec<(String, Zeroizing<String>)>, String> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let Some((raw_k, raw_v)) = body.split_once('=') else {
            return Err(format!("Invalid .env line {}: expected KEY=VALUE", idx + 1));
        };
        let key = raw_k.trim();
        if key.is_empty() {
            return Err(format!("Invalid .env line {}: empty key", idx + 1));
        }
        let val = if raw_v.trim_start().starts_with('#') {
            Zeroizing::new(String::new())
        } else {
            parse_env_value(raw_v.trim())
        };
        out.push((key.to_string(), val));
    }
    Ok(out)
}

fn parse_env_value(raw: &str) -> Zeroizing<String> {
    if let Some(after_open) = raw.strip_prefix('"') {
        let mut out = Zeroizing::new(String::with_capacity(after_open.len()));
        let mut chars = after_open.char_indices();
        let mut closed_at = None;
        while let Some((idx, c)) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some((_, 'n')) => out.push('\n'),
                    Some((_, 'r')) => out.push('\r'),
                    Some((_, 't')) => out.push('\t'),
                    Some((_, '"')) => out.push('"'),
                    Some((_, '\\')) => out.push('\\'),
                    Some((_, other)) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else if c == '"' {
                closed_at = Some(idx);
                break;
            } else {
                out.push(c);
            }
        }
        if let Some(end_idx) = closed_at {
            let rest = after_open[end_idx + 1..].trim_start();
            if rest.is_empty() || rest.starts_with('#') {
                return out;
            }
        }
    }
    if let Some(after_open) = raw.strip_prefix('\'') {
        if let Some(end_idx) = after_open.find('\'') {
            let rest = after_open[end_idx + 1..].trim_start();
            if rest.is_empty() || rest.starts_with('#') {
                return Zeroizing::new(after_open[..end_idx].to_string());
            }
        }
    }
    let comment_pos = [raw.find(" #"), raw.find("\t#")]
        .into_iter()
        .flatten()
        .min();
    let without_comment = comment_pos.map(|pos| &raw[..pos]).unwrap_or(raw);
    Zeroizing::new(without_comment.trim_end().to_string())
}

fn atomic_write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "Invalid file path without parent directory".to_string())?;
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let mut rand_bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut rand_bytes);
    let suffix: String = rand_bytes.iter().map(|b| format!("{:02x}", b)).collect();
    let tmp_path = parent.join(format!(".{}.tmp.{}", file_name, suffix));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path).map_err(|e| e.to_string())?;
    let write_res = (|| -> Result<(), String> {
        file.write_all(data).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    })();
    drop(file);

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.to_string());
    }
    Ok(())
}

pub fn validate_secret_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
    {
        return Err(format!("Invalid secret name '{}'", name));
    }
    Ok(())
}

pub fn validate_route_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(format!("Invalid route name '{}'", name));
    }
    Ok(())
}

pub fn validate_upstream_url(url: &str, allow_insecure_http: bool) -> Result<(), String> {
    let parsed = url::Url::parse(url).map_err(|e| format!("Invalid upstream URL: {}", e))?;
    let missing_host = parsed.host_str().is_none()
        || url
            .trim_start()
            .split_once("://")
            .is_some_and(|(_, after)| after.starts_with('/'));
    match parsed.scheme() {
        "https" => {
            if missing_host {
                return Err("Upstream URL must have a host".into());
            }
            Ok(())
        }
        "http" => {
            if missing_host {
                return Err("Upstream URL must have a host".into());
            }
            if allow_insecure_http {
                return Ok(());
            }
            let is_loopback = match parsed.host() {
                Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                None => false,
            };
            if is_loopback {
                Ok(())
            } else {
                Err(
                    "Upstream URL must use https:// (or localhost/127.0.0.1, or pass --allow-insecure-http)"
                        .into(),
                )
            }
        }
        _ => Err(
            "Upstream URL must use https:// (or localhost/127.0.0.1, or pass --allow-insecure-http)"
                .into(),
        ),
    }
}

pub(crate) fn push_percent_encoded(input: &str, uppercase: bool, out: &mut String) {
    const HEX_UP: &[u8; 16] = b"0123456789ABCDEF";
    const HEX_LO: &[u8; 16] = b"0123456789abcdef";
    let hex = if uppercase { HEX_UP } else { HEX_LO };
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex[(b >> 4) as usize] as char);
            out.push(hex[(b & 0x0f) as usize] as char);
        }
    }
}

fn percent_encode(input: &str, uppercase: bool) -> String {
    let mut out = String::with_capacity(input.len());
    push_percent_encoded(input, uppercase, &mut out);
    out
}
