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
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
struct VaultBlob {
    v: u8,
    salt: String,
    nonce: String,
    ct: String,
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

struct CachedVault {
    stamp: VaultStamp,
    secrets: BTreeMap<String, Zeroizing<String>>,
}

#[derive(Clone)]
pub struct SecretStore {
    pub vault_dir: PathBuf,
    vault_file: PathBuf,
    key_file: PathBuf,
    routes_file: PathBuf,
    passphrase: Option<Zeroizing<String>>,
    cache: Arc<Mutex<Option<CachedVault>>>,
}

impl SecretStore {
    pub fn new(vault_dir: Option<PathBuf>, passphrase: Option<String>) -> Self {
        let dir = vault_dir.unwrap_or_else(|| {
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
        }
    }

    fn ensure_dir(&self) -> Result<(), String> {
        fs::create_dir_all(&self.vault_dir).map_err(|e| e.to_string())?;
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
        let bytes = fs::read(&self.key_file).map_err(|e| e.to_string())?;
        let trimmed = bytes
            .into_iter()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        Ok(Zeroizing::new(trimmed))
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

    fn load_all(&self) -> Result<BTreeMap<String, Zeroizing<String>>, String> {
        if !self.vault_file.is_file() {
            if let Ok(mut guard) = self.cache.lock() {
                *guard = None;
            }
            return Ok(BTreeMap::new());
        }

        let stamp = self.vault_stamp()?;
        {
            let guard = self
                .cache
                .lock()
                .map_err(|_| "Vault cache lock poisoned".to_string())?;
            if let Some(ref cached) = *guard {
                if cached.stamp == stamp {
                    return Ok(cached.secrets.clone());
                }
            }
        }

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

        if let Ok(mut guard) = self.cache.lock() {
            *guard = Some(CachedVault {
                stamp,
                secrets: secrets.clone(),
            });
        }
        Ok(secrets)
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

        let blob = VaultBlob {
            v: 1,
            salt: B64.encode(salt),
            nonce: B64.encode(nonce_bytes),
            ct: B64.encode(ct),
        };
        let serialized = serde_json::to_string_pretty(&blob).map_err(|e| e.to_string())? + "\n";
        atomic_write_private(&self.vault_file, serialized.as_bytes())?;

        if let Ok(mut guard) = self.cache.lock() {
            *guard = self.vault_stamp().ok().map(|stamp| CachedVault {
                stamp,
                secrets: data.clone(),
            });
        }
        Ok(())
    }

    pub fn set_secret(&self, name: &str, value: &str) -> Result<(), String> {
        validate_secret_name(name)?;
        let mut data = self.load_all()?;
        data.insert(name.to_string(), Zeroizing::new(value.to_string()));
        self.save_all(&data)
    }

    pub fn get_secret(&self, name: &str) -> Result<Option<Zeroizing<String>>, String> {
        let mut data = self.load_all()?;
        Ok(data.remove(name))
    }

    pub fn delete_secret(&self, name: &str) -> Result<bool, String> {
        let mut data = self.load_all()?;
        let existed = data.remove(name).is_some();
        if existed {
            self.save_all(&data)?;
        }
        Ok(existed)
    }

    pub fn list_secrets(&self) -> Result<Vec<(String, String)>, String> {
        let data = self.load_all()?;
        let mut out = Vec::with_capacity(data.len());
        for (k, v) in data {
            let preview = if v.chars().count() > 6 {
                format!("{}****", v.chars().take(4).collect::<String>())
            } else {
                "****".to_string()
            };
            out.push((k, preview));
        }
        Ok(out)
    }

    /// Redact raw, Base64-encoded (standard, no-pad, URL-safe), and URL-encoded forms of every stored secret.
    pub fn redact_bytes(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        if data.is_empty() {
            return Ok(Vec::new());
        }
        let secrets = self.load_all()?;
        let mut pairs: Vec<(String, Zeroizing<String>)> = secrets.into_iter().collect();
        pairs.sort_by_key(|a| std::cmp::Reverse(a.1.len()));

        let mut out = data.to_vec();
        for (name, val) in pairs {
            if val.len() < 4 {
                continue;
            }
            let tag = format!("[REDACTED:{}]", name);
            replace_bytes(&mut out, val.as_bytes(), tag.as_bytes());

            for engine in [&B64, &B64_URL, &B64_NO_PAD, &B64_URL_NO_PAD] {
                let encoded = Zeroizing::new(engine.encode(val.as_bytes()));
                if encoded.len() >= 6 {
                    replace_bytes(&mut out, encoded.as_bytes(), tag.as_bytes());
                }
            }

            for upper in [true, false] {
                let urlenc = Zeroizing::new(percent_encode(val.as_str(), upper));
                if urlenc.as_str() != val.as_str() {
                    replace_bytes(&mut out, urlenc.as_bytes(), tag.as_bytes());
                }
            }
        }
        Ok(out)
    }

    /// Redact raw, Base64-encoded, and URL-encoded forms of every stored secret in UTF-8 text.
    pub fn redact_text(&self, text: &str) -> Result<String, String> {
        let bytes = self.redact_bytes(text.as_bytes())?;
        String::from_utf8(bytes).map_err(|e| e.to_string())
    }

    pub fn load_routes(&self) -> Result<HashMap<String, RouteConfig>, String> {
        if !self.routes_file.is_file() {
            return Ok(HashMap::new());
        }
        let raw = fs::read_to_string(&self.routes_file).map_err(|e| e.to_string())?;
        serde_json::from_str(&raw).map_err(|e| e.to_string())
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
        let mut routes = self.load_routes()?;
        routes.insert(
            name.to_string(),
            RouteConfig {
                target: target_base.trim_end_matches('/').to_string(),
                headers,
            },
        );
        let text = serde_json::to_string_pretty(&routes).map_err(|e| e.to_string())? + "\n";
        atomic_write_private(&self.routes_file, text.as_bytes())
    }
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

fn replace_bytes(haystack: &mut Vec<u8>, needle: &[u8], replacement: &[u8]) {
    if needle.is_empty() || haystack.len() < needle.len() {
        return;
    }
    let mut i = 0;
    let mut out = Vec::new();
    while let Some(pos) = haystack[i..]
        .windows(needle.len())
        .position(|w| w == needle)
    {
        if out.is_empty() {
            out.reserve(haystack.len());
        }
        out.extend_from_slice(&haystack[i..i + pos]);
        out.extend_from_slice(replacement);
        i += pos + needle.len();
    }
    if !out.is_empty() {
        out.extend_from_slice(&haystack[i..]);
        *haystack = out;
    }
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
    match parsed.scheme() {
        "https" => {
            if parsed.host_str().is_none() {
                return Err("Upstream URL must have a host".into());
            }
            Ok(())
        }
        "http" => {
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

fn percent_encode(input: &str, uppercase: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if uppercase {
            out.push_str(&format!("%{:02X}", b));
        } else {
            out.push_str(&format!("%{:02x}", b));
        }
    }
    out
}
