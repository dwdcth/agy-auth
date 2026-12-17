use super::models::Account;
use std::path::PathBuf;

/// Native Antigravity credential-slot naming, verified against the official
/// language-server binaries (desktop 2.35–2.41) and CLI (1.5.16–1.5.31):
/// keyring service "gemini" holds accounts "antigravity" (regular) and
/// "antigravity-unified" (unified-session mode, desktop 2.39+ / CLI 1.5.25+),
/// with file fallbacks under `~/.gemini`: `jetski-standalone-oauth-token(-unified)`,
/// the mode flag `antigravity-unified-session`, and the 1h keyring-failure
/// marker `cache/antigravity-keyring-unavailable`.
const KEYRING_SERVICE: &str = "gemini";
const KEYRING_ACCOUNT_REGULAR: &str = "antigravity";
const KEYRING_ACCOUNT_UNIFIED: &str = "antigravity-unified";
const UNIFIED_SESSION_FLAG: &str = "antigravity-unified-session";
/// Linux-only: after a keyring failure the language server writes this marker
/// and serves from its file fallback for an hour.
#[cfg(target_os = "linux")]
const KEYRING_MARKER_TTL_SECS: u64 = 60 * 60;

fn gemini_home() -> Result<PathBuf, String> {
    let home = dirs::home_dir().ok_or("Unable to get home directory")?;
    Ok(home.join(".gemini"))
}

/// True while the unified-session flag file exists: the language server keeps
/// its credential in the `antigravity-unified` slot instead of `antigravity`.
fn unified_session_active() -> bool {
    gemini_home()
        .map(|dir| dir.join(UNIFIED_SESSION_FLAG).exists())
        .unwrap_or(false)
}

/// The keyring account name of the currently active credential slot.
fn active_keyring_account() -> &'static str {
    if unified_session_active() {
        KEYRING_ACCOUNT_UNIFIED
    } else {
        KEYRING_ACCOUNT_REGULAR
    }
}

/// Desktop language-server token files, active slot's first.
pub fn ls_token_file_candidates() -> Vec<PathBuf> {
    let Ok(gemini) = gemini_home() else {
        return Vec::new();
    };
    let mut files = vec![
        gemini.join("jetski-standalone-oauth-token-unified"),
        gemini.join("jetski-standalone-oauth-token"),
    ];
    if !unified_session_active() {
        files.swap(0, 1);
    }
    files
}

/// After a keyring failure the language server writes a marker and serves from
/// the file fallback itself for an hour; the keyring copy may be stale then.
#[cfg(target_os = "linux")]
fn keyring_marker_fresh() -> bool {
    let Ok(gemini) = gemini_home() else {
        return false;
    };
    // Only the active slot's marker matters: a failure of the other slot does
    // not make the current keyring copy stale.
    marker_fresh(
        &gemini
            .join("cache")
            .join(format!("{}-keyring-unavailable", active_keyring_account())),
    )
}

#[cfg(target_os = "linux")]
fn marker_fresh(path: &std::path::Path) -> bool {
    std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .map(|modified| marker_within_ttl(modified, std::time::SystemTime::now()))
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn marker_within_ttl(modified: std::time::SystemTime, now: std::time::SystemTime) -> bool {
    match now.duration_since(modified) {
        Ok(age) => age.as_secs() < KEYRING_MARKER_TTL_SECS,
        // A marker stamped in the future (clock skew) is treated as stale.
        Err(_) => false,
    }
}

#[derive(serde::Serialize)]
struct AntigravityCredentialToken {
    access_token: String,
    token_type: String,
    refresh_token: String,
    expiry: String,
}

#[derive(serde::Serialize)]
struct AntigravityCredentialPayload {
    token: AntigravityCredentialToken,
    auth_method: String,
}

#[derive(Debug, serde::Deserialize)]
struct StoredAntigravityCredentialToken {
    access_token: Option<String>,
    refresh_token: Option<String>,
    token_type: Option<String>,
    expiry: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct StoredAntigravityCredentialPayload {
    /// `null` means the account is signed out; only then is the field absent.
    token: Option<StoredAntigravityCredentialToken>,
    auth_method: Option<String>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct AntigravitySystemCredential {
    pub access_token: Option<String>,
    pub refresh_token: String,
    pub token_type: Option<String>,
    pub expiry: Option<String>,
    pub auth_method: Option<String>,
}

fn normalize_non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

fn normalize_antigravity_credential_secret(secret: &str) -> Result<String, String> {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Err("Antigravity system credential is empty".to_string());
    }

    // Go keyring on macOS stores: go-keyring-base64:<base64(json)>
    if let Some(encoded) = trimmed.strip_prefix("go-keyring-base64:") {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let decoded = STANDARD
            .decode(encoded.trim())
            .map_err(|e| format!("Failed to decode go-keyring payload: {}", e))?;
        return String::from_utf8(decoded)
            .map_err(|e| format!("Invalid UTF-8 in go-keyring payload: {}", e));
    }

    Ok(trimmed.to_string())
}

/// Parse a stored credential secret. `Ok(None)` means the stored payload is a
/// signed-out record (`token: null`), not an error.
fn parse_antigravity_system_credential(
    secret: &str,
) -> Result<Option<AntigravitySystemCredential>, String> {
    let payload_json = normalize_antigravity_credential_secret(secret)?;
    let payload: StoredAntigravityCredentialPayload = serde_json::from_str(&payload_json)
        .map_err(|e| format!("Failed to parse Antigravity system credential: {}", e))?;
    let Some(token) = payload.token else {
        return Ok(None);
    };
    let refresh_token = normalize_non_empty(token.refresh_token.as_deref())
        .ok_or_else(|| "Antigravity system credential missing refresh_token".to_string())?;

    Ok(Some(AntigravitySystemCredential {
        access_token: normalize_non_empty(token.access_token.as_deref()),
        refresh_token,
        token_type: normalize_non_empty(token.token_type.as_deref()),
        expiry: normalize_non_empty(token.expiry.as_deref()),
        auth_method: normalize_non_empty(payload.auth_method.as_deref()),
    }))
}

/// Read the currently active Antigravity credential from OS secret storage.
pub fn read_antigravity_system_credential() -> Result<Option<AntigravitySystemCredential>, String> {
    let secret = read_antigravity_system_credential_secret()?;
    match secret {
        Some(secret) => parse_antigravity_system_credential(&secret),
        None => Ok(None),
    }
}

/// Windows Credential Manager FFI, shared by the read and write paths (the
/// struct/extern declarations used to be duplicated in both).
#[cfg(target_os = "windows")]
mod win_cred {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[repr(C)]
    pub(super) struct FileTime {
        pub(super) dw_low_date_time: u32,
        pub(super) dw_high_date_time: u32,
    }

    #[repr(C)]
    pub(super) struct CredentialW {
        pub(super) flags: u32,
        pub(super) cred_type: u32,
        pub(super) target_name: *const u16,
        pub(super) comment: *const u16,
        pub(super) last_written: FileTime,
        pub(super) credential_blob_size: u32,
        pub(super) credential_blob: *const u8,
        pub(super) persist: u32,
        pub(super) attribute_count: u32,
        pub(super) attributes: *const std::ffi::c_void,
        pub(super) target_alias: *const u16,
        pub(super) user_name: *const u16,
    }

    #[link(name = "advapi32")]
    extern "system" {
        pub(super) fn CredReadW(
            target_name: *const u16,
            type_: u32,
            flags: u32,
            credential: *mut *mut CredentialW,
        ) -> i32;
        pub(super) fn CredWriteW(credential: *const CredentialW, flags: u32) -> i32;
        pub(super) fn CredFree(buffer: *mut std::ffi::c_void);
    }

    pub(super) const CRED_TYPE_GENERIC: u32 = 1;
    pub(super) const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;
    pub(super) const ERROR_NOT_FOUND: i32 = 1168;

    pub(super) fn wide(value: &str) -> Vec<u16> {
        OsStr::new(value)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// RAII guard freeing the CREDENTIAL buffer returned by `CredReadW`, so
    /// `CredFree` runs on every path including early returns.
    pub(super) struct CredentialGuard {
        ptr: *mut CredentialW,
    }

    impl CredentialGuard {
        pub(super) fn new(ptr: *mut CredentialW) -> Self {
            Self { ptr }
        }

        pub(super) fn get(&self) -> Option<&CredentialW> {
            if self.ptr.is_null() {
                None
            } else {
                Some(unsafe { &*self.ptr })
            }
        }
    }

    impl Drop for CredentialGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe { CredFree(self.ptr.cast()) };
            }
        }
    }
}

fn read_antigravity_system_credential_secret() -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;

        let output = Command::new("security")
            .args([
                "find-generic-password",
                "-s",
                KEYRING_SERVICE,
                "-a",
                active_keyring_account(),
                "-w",
            ])
            .output()
            .map_err(|e| format!("Failed to run security command: {}", e))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // Item not found
            if stderr.contains("could not be found") || stderr.contains("SecKeychainSearchCopyNext")
            {
                return Ok(None);
            }
            return Err(format!("Keychain read failed: {}", stderr.trim()));
        }

        let secret = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if secret.is_empty() {
            Ok(None)
        } else {
            Ok(Some(secret))
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::ptr;
        use win_cred::{wide, CredReadW, CredentialGuard, CRED_TYPE_GENERIC, ERROR_NOT_FOUND};

        let target_wide = wide(&format!("{}:{}", KEYRING_SERVICE, active_keyring_account()));
        let mut credential_ptr: *mut win_cred::CredentialW = ptr::null_mut();

        unsafe {
            if CredReadW(
                target_wide.as_ptr(),
                CRED_TYPE_GENERIC,
                0,
                &mut credential_ptr,
            ) == 0
            {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(ERROR_NOT_FOUND) {
                    return Ok(None);
                }
                return Err(format!(
                    "Failed to read Windows Credential Manager: {}",
                    error
                ));
            }
        }

        // The guard frees the buffer on every return path below.
        let guard = CredentialGuard::new(credential_ptr);
        let Some(credential) = guard.get() else {
            return Ok(None);
        };

        let secret = if credential.credential_blob.is_null() || credential.credential_blob_size == 0
        {
            String::new()
        } else {
            // SAFETY: `credential` is a live CREDENTIALW whose blob spans
            // exactly `credential_blob_size` bytes, per the Windows contract.
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    credential.credential_blob,
                    credential.credential_blob_size as usize,
                )
            };
            String::from_utf8_lossy(bytes).trim().to_string()
        };

        if secret.is_empty() {
            Ok(None)
        } else {
            Ok(Some(secret))
        }
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::{Command, Stdio};

        // While the keyring-failure marker is fresh the language server serves
        // from its file fallback itself, so the keyring copy may be stale.
        if !keyring_marker_fresh() {
            let spawn_result = Command::new("secret-tool")
                .args([
                    "lookup",
                    "service",
                    KEYRING_SERVICE,
                    "username",
                    active_keyring_account(),
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn();

            let child = match spawn_result {
                Ok(child) => child,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // secret-tool is not installed; the token files are the storage.
                    return read_credential_fallback_files();
                }
                Err(e) => return Err(format!("Failed to run secret-tool: {}", e)),
            };

            let output = match wait_output_with_timeout(child) {
                Ok(output) => output,
                Err(secret_tool_err) => {
                    // Degradation path: on headless Linux (no GUI session) or
                    // with a locked keyring daemon, `secret-tool lookup` can
                    // time out even though the token files hold a valid
                    // credential. Serve the file fallback first; only when it
                    // holds nothing either is the keyring error surfaced.
                    return match read_credential_fallback_files() {
                        Ok(Some(secret)) => Ok(Some(secret)),
                        Ok(None) => Err(secret_tool_err),
                        Err(fallback_err) => Err(fallback_err),
                    };
                }
            };
            if output.status.success() {
                let secret = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !secret.is_empty() {
                    return Ok(Some(secret));
                }
            }
        }

        // Secret Service unavailable or empty; fall back to the token files.
        read_credential_fallback_files()
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Ok(None)
    }
}

fn build_antigravity_credential_payload(account: &Account) -> Result<String, String> {
    let expiry = chrono::DateTime::from_timestamp(account.token.expiry_timestamp, 0)
        .unwrap_or_else(chrono::Utc::now)
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true);

    serde_json::to_string(&AntigravityCredentialPayload {
        token: AntigravityCredentialToken {
            access_token: account.token.access_token.clone(),
            token_type: "Bearer".to_string(),
            refresh_token: account.token.refresh_token.clone(),
            expiry,
        },
        auth_method: "consumer".to_string(),
    })
    .map_err(|e| format!("Failed to serialize credential payload: {}", e))
}

pub fn write_antigravity_system_credential(account: &Account) -> Result<(), String> {
    let payload_json = build_antigravity_credential_payload(account)?;

    #[cfg(target_os = "macos")]
    {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use std::process::Command;

        let encoded_payload = STANDARD.encode(&payload_json);
        let keychain_value = format!("go-keyring-base64:{}", encoded_payload);

        // `-U` makes add-generic-password add-or-update the item atomically;
        // the previous delete-then-add sequence left a window where agy / the
        // language server could read a missing credential.
        // `-A` lets any app read the item without a GUI prompt and must stay:
        // agy and the language server are separate binaries sharing this entry.
        let output = Command::new("security")
            .args([
                "add-generic-password",
                "-U",
                "-s",
                KEYRING_SERVICE,
                "-a",
                active_keyring_account(),
                "-w",
                &keychain_value,
                "-A",
            ])
            .output()
            .map_err(|e| format!("Failed to run security command: {}", e))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("Keychain write failed: {}", stderr.trim()));
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::ptr;
        use win_cred::{
            wide, CredWriteW, CredentialW, FileTime, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
        };

        let active_account = active_keyring_account();
        let target_wide = wide(&format!("{}:{}", KEYRING_SERVICE, active_account));
        let user_wide = wide(active_account);
        let secret = payload_json.as_bytes();
        let credential_blob_size = u32::try_from(secret.len())
            .map_err(|_| "Windows credential payload exceeds 4 GiB".to_string())?;

        let credential = CredentialW {
            flags: 0,
            cred_type: CRED_TYPE_GENERIC,
            target_name: target_wide.as_ptr(),
            comment: ptr::null(),
            last_written: FileTime {
                dw_low_date_time: 0,
                dw_high_date_time: 0,
            },
            credential_blob_size,
            credential_blob: secret.as_ptr(),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            attribute_count: 0,
            attributes: ptr::null(),
            target_alias: ptr::null(),
            user_name: user_wide.as_ptr(),
        };

        // CredWriteW creates or replaces the entry atomically; the previous
        // CredDeleteW pre-delete was redundant and widened the failure window.
        unsafe {
            if CredWriteW(&credential, 0) == 0 {
                return Err(format!(
                    "Failed to write to Windows Credential Manager: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        use colored::Colorize;

        // The AGY CLI reads its token file directly when no Secret Service is
        // available (headless Linux), and the desktop language server does the
        // same via its own fallback file, so keep both in sync with the active
        // account. Writing goes to the currently active credential slot.
        write_antigravity_cli_token_file(account)?;
        if let Some(ls_path) = ls_token_file_candidates().first() {
            if let Err(e) = write_token_profile_file(account, ls_path) {
                eprintln!(
                    "{} Failed to update the Antigravity language-server credential file {}: {}",
                    "Warning:".yellow().bold(),
                    ls_path.display(),
                    e
                );
            }
        }

        if let Err(e) = write_antigravity_credential_via_secret_tool(&payload_json) {
            eprintln!(
                "{} Secret Service unavailable ({}); only the AGY CLI token file at {} was updated. Install libsecret-tools and gnome-keyring for native keyring storage.",
                "Warning:".yellow().bold(),
                e,
                antigravity_cli_token_path()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| "<unknown>".to_string())
            );
        }
    }

    Ok(())
}

/// Location of the AGY CLI's own file-based credential fallback.
#[cfg(target_os = "linux")]
fn antigravity_cli_token_path() -> Result<PathBuf, String> {
    let home = dirs::home_dir().ok_or("Unable to get home directory")?;
    Ok(home
        .join(".gemini")
        .join("antigravity-cli")
        .join("antigravity-oauth-token"))
}

/// First usable file fallback: the language-server token files (active slot
/// first), then the AGY CLI token file. Signed-out records (`token: null`)
/// do not stop the search: the next candidate may still hold credentials.
#[cfg(target_os = "linux")]
fn read_credential_fallback_files() -> Result<Option<String>, String> {
    let mut candidates = ls_token_file_candidates();
    if let Ok(cli_path) = antigravity_cli_token_path() {
        candidates.push(cli_path);
    }
    read_credential_from_files(&candidates)
}

/// Shared core of [`read_credential_fallback_files`], parameterized over the
/// candidate list so tests can drive arbitrary file layouts.
#[cfg(target_os = "linux")]
fn read_credential_from_files(candidates: &[PathBuf]) -> Result<Option<String>, String> {
    for path in candidates {
        let content = match std::fs::read_to_string(path) {
            Ok(content) => content,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "Failed to read token file {}: {}",
                    path.display(),
                    e
                ))
            }
        };
        let trimmed = content.trim();
        if trimmed.is_empty() {
            continue;
        }
        match parse_antigravity_system_credential(trimmed) {
            // A signed-out record: keep looking at the next candidate.
            Ok(None) => continue,
            Ok(Some(_)) => return Ok(Some(trimmed.to_string())),
            Err(e) => {
                return Err(format!(
                    "Failed to parse token file {}: {}",
                    path.display(),
                    e
                ))
            }
        }
    }
    Ok(None)
}

#[cfg(target_os = "linux")]
fn extract_id_token_email(id_token: Option<&str>) -> Option<String> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let payload_b64 = id_token?.trim().split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(payload_b64))
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    claims
        .get("email")?
        .as_str()
        .map(str::trim)
        .filter(|email| !email.is_empty())
        .map(ToOwned::to_owned)
}

/// Payload format written by the AGY CLI itself to `antigravity-oauth-token`.
#[cfg(target_os = "linux")]
#[derive(serde::Serialize)]
struct AntigravityCliTokenFile {
    token: AntigravityCliTokenFileToken,
    auth_method: String,
    id_token_email: String,
}

#[cfg(target_os = "linux")]
#[derive(serde::Serialize)]
struct AntigravityCliTokenFileToken {
    access_token: String,
    token_type: String,
    refresh_token: String,
    expiry: String,
    expires_in: i64,
}

#[cfg(target_os = "linux")]
fn write_antigravity_cli_token_file(account: &Account) -> Result<(), String> {
    let path = antigravity_cli_token_path()?;
    // agy-auth owns the `antigravity-cli` directory, so it is safe to enforce
    // owner-only permissions there. `~/.gemini` itself is shared with the
    // native CLI / language server and is never chmod'd by agy-auth.
    if let Some(parent) = path.parent() {
        super::fs_util::ensure_private_dir(parent)?;
    }
    write_token_profile_file(account, &path)
}

/// Payload format written by the AGY CLI itself to `antigravity-oauth-token`
/// and by the desktop language server to `jetski-standalone-oauth-token`.
#[cfg(target_os = "linux")]
fn write_token_profile_file(account: &Account, path: &std::path::Path) -> Result<(), String> {
    let expiry = chrono::DateTime::from_timestamp(account.token.expiry_timestamp, 0)
        .unwrap_or_else(chrono::Utc::now);
    let expiry_local = chrono::DateTime::<chrono::Local>::from(expiry)
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, false);
    let expires_in = (account.token.expiry_timestamp - chrono::Utc::now().timestamp()).max(0);

    let id_token_email = extract_id_token_email(account.token.id_token.as_deref())
        .unwrap_or_else(|| account.email.clone());

    let payload = serde_json::to_string(&AntigravityCliTokenFile {
        token: AntigravityCliTokenFileToken {
            access_token: account.token.access_token.clone(),
            token_type: account.token.token_type.clone(),
            refresh_token: account.token.refresh_token.clone(),
            expiry: expiry_local,
            expires_in,
        },
        auth_method: "consumer".to_string(),
        id_token_email,
    })
    .map_err(|e| format!("Failed to serialize AGY CLI token file: {}", e))?;

    // Parents like `~/.gemini` are shared with the native CLI / language
    // server: create them when missing but never change their mode. The file
    // itself lands owner-only (0600) through the atomic private write, which
    // also removes the old truncate-then-chmod TOCTOU window.
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Failed to create token directory {}: {}",
                parent.display(),
                e
            )
        })?;
    }
    super::fs_util::atomic_write_private(path, payload.as_bytes())
}

#[cfg(target_os = "linux")]
fn write_antigravity_credential_via_secret_tool(payload_json: &str) -> Result<(), String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("secret-tool")
        .args([
            "store",
            "--label=gemini",
            "service",
            KEYRING_SERVICE,
            "username",
            active_keyring_account(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn secret-tool: {}", e))?;

    // Keep any stdin write error aside instead of failing fast: when
    // secret-tool dies early the write fails with a broken pipe, but the
    // child must still be reaped below, and its stderr carries the real
    // reason it died. The child's exit status is therefore reported first.
    let mut stdin = child.stdin.take();
    let write_err = stdin
        .as_mut()
        .and_then(|pipe| pipe.write_all(payload_json.as_bytes()).err())
        .map(|e| format!("failed to write to secret-tool: {}", e));
    // Dropping stdin closes the pipe so secret-tool sees EOF.
    drop(stdin);

    let output = wait_output_with_timeout(child)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("secret-tool write failed: {}", stderr.trim()));
    }
    if let Some(write_err) = write_err {
        return Err(write_err);
    }

    Ok(())
}

/// Reap a spawned secret-tool child with a hard timeout: poll `try_wait()` and
/// on expiry `kill()` + `wait()` so a wedged keyring daemon (no GUI session,
/// locked keyring) can never hang the CLI forever.
#[cfg(target_os = "linux")]
fn wait_output_with_timeout(
    mut child: std::process::Child,
) -> Result<std::process::Output, String> {
    use std::io::Read;
    use std::time::{Duration, Instant};

    const SECRET_TOOL_TIMEOUT: Duration = Duration::from_secs(10);

    // Drain stdout/stderr on helper threads so the child can never deadlock on
    // a full pipe while we poll, and the data is ready once it exits.
    let mut stdout_thread = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buffer = Vec::new();
            let _ = pipe.read_to_end(&mut buffer);
            buffer
        })
    });
    let mut stderr_thread = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buffer = Vec::new();
            let _ = pipe.read_to_end(&mut buffer);
            buffer
        })
    });

    // Join a drainer thread once its pipe is at EOF; `take` makes collecting
    // the same handle twice yield an empty buffer instead of double-joining.
    let collect = |handle: &mut Option<std::thread::JoinHandle<Vec<u8>>>| {
        handle
            .take()
            .and_then(|handle| handle.join().ok())
            .unwrap_or_default()
    };

    let deadline = Instant::now() + SECRET_TOOL_TIMEOUT;
    let status = loop {
        match child
            .try_wait()
            .map_err(|e| format!("failed to wait for secret-tool: {}", e))?
        {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                // The kill + wait above released the child's pipe write ends,
                // so both drainers see EOF and join promptly; reaping them
                // here keeps the timeout path from abandoning the threads.
                let _ = collect(&mut stdout_thread);
                let _ = collect(&mut stderr_thread);
                return Err(format!(
                    "secret-tool timed out after {}s (keyring daemon not responding?)",
                    SECRET_TOOL_TIMEOUT.as_secs()
                ));
            }
            None => std::thread::sleep(Duration::from_millis(25)),
        }
    };

    Ok(std::process::Output {
        status,
        stdout: collect(&mut stdout_thread),
        stderr: collect(&mut stderr_thread),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_out_null_token_is_not_a_credential() {
        let parsed =
            parse_antigravity_system_credential(r#"{"token":null,"auth_method":"consumer"}"#);
        assert!(matches!(parsed, Ok(None)));
    }

    #[test]
    fn parses_native_profile_payload() {
        let payload = r#"{"token":{"access_token":"ya29.a0","token_type":"Bearer","refresh_token":"1//0eabc","expiry":"2026-12-16T00:00:00Z"},"auth_method":"consumer","id_token_email":"user@gmail.com","unified":true}"#;
        let parsed = parse_antigravity_system_credential(payload)
            .expect("payload should parse")
            .expect("token should be present");
        assert_eq!(parsed.refresh_token, "1//0eabc");
        assert_eq!(parsed.auth_method.as_deref(), Some("consumer"));
    }

    #[test]
    fn parses_go_keyring_base64_wrapped_payload() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let payload = r#"{"token":{"refresh_token":"1//0eabc"}}"#;
        let wrapped = format!("go-keyring-base64:{}", STANDARD.encode(payload));
        let parsed = parse_antigravity_system_credential(&wrapped)
            .expect("wrapped payload should parse")
            .expect("token should be present");
        assert_eq!(parsed.refresh_token, "1//0eabc");
    }

    #[test]
    fn missing_refresh_token_is_an_error() {
        let parsed = parse_antigravity_system_credential(r#"{"token":{"access_token":"ya29"}} "#);
        assert!(parsed.is_err());
    }

    #[cfg(target_os = "linux")]
    mod linux {
        use super::*;

        fn write_file(path: &std::path::Path, content: &str) {
            std::fs::write(path, content).unwrap();
        }

        const SIGNED_OUT: &str = r#"{"token":null,"auth_method":"consumer"}"#;
        const SIGNED_IN: &str = r#"{"token":{"access_token":"ya29.a0","token_type":"Bearer","refresh_token":"1//0eabc","expiry":"2026-12-16T00:00:00Z"},"auth_method":"consumer"}"#;

        #[test]
        fn fallback_files_skip_signed_out_records() {
            let dir = tempfile::tempdir().unwrap();
            let signed_out = dir.path().join("unified");
            let signed_in = dir.path().join("regular");
            write_file(&signed_out, SIGNED_OUT);
            write_file(&signed_in, SIGNED_IN);

            // The first candidate is a signed-out record: the search must
            // continue to the next candidate instead of returning nothing.
            let secret = read_credential_from_files(&[signed_out.clone(), signed_in.clone()])
                .unwrap()
                .expect("second candidate holds credentials");
            let parsed = parse_antigravity_system_credential(&secret)
                .unwrap()
                .expect("secret parses to a credential");
            assert_eq!(parsed.refresh_token, "1//0eabc");

            // All candidates signed out -> no credential.
            assert!(read_credential_from_files(&[signed_out]).unwrap().is_none());
        }

        #[test]
        fn fallback_files_skip_empty_files_and_report_corrupt_ones() {
            let dir = tempfile::tempdir().unwrap();
            let empty = dir.path().join("empty");
            let valid = dir.path().join("valid");
            write_file(&empty, "   \n");
            write_file(&valid, SIGNED_IN);
            let secret = read_credential_from_files(&[empty, valid])
                .unwrap()
                .expect("empty files are skipped");
            assert!(secret.contains("1//0eabc"));

            let corrupt = dir.path().join("corrupt");
            write_file(&corrupt, "not json");
            assert!(read_credential_from_files(&[corrupt]).is_err());
        }

        #[test]
        fn marker_ttl_rejects_stale_and_future_markers() {
            use std::time::{Duration, SystemTime};
            let now = SystemTime::now();
            assert!(marker_within_ttl(now, now));
            assert!(marker_within_ttl(now - Duration::from_secs(600), now));
            assert!(!marker_within_ttl(
                now - Duration::from_secs(KEYRING_MARKER_TTL_SECS + 1),
                now
            ));
            // A marker stamped in the future (clock skew) counts as stale.
            assert!(!marker_within_ttl(now + Duration::from_secs(600), now));
        }

        #[cfg(unix)]
        #[test]
        fn cli_token_file_is_private_and_gemini_root_keeps_its_mode() {
            use std::os::unix::fs::PermissionsExt;

            let account = Account {
                id: "test-id".to_string(),
                email: "user@example.com".to_string(),
                name: None,
                tags: Vec::new(),
                notes: None,
                token: crate::models::TokenData::new(
                    "ya29.a0".to_string(),
                    "1//0eabc".to_string(),
                    3600,
                    Some("user@example.com".to_string()),
                ),
                quota: None,
                tier: None,
                tier_name: None,
                tier_updated_at: None,
                disabled: false,
                disabled_reason: None,
                disabled_at: None,
                created_at: 0,
                last_used: 0,
            };

            let gemini = tempfile::tempdir().unwrap();
            // Pretend this is the shared `~/.gemini` root with a relaxed mode.
            std::fs::set_permissions(gemini.path(), std::fs::Permissions::from_mode(0o755))
                .unwrap();

            let ls_path = gemini.path().join("jetski-standalone-oauth-token");
            write_token_profile_file(&account, &ls_path).unwrap();

            // The token file is owner-only; the shared parent was only created,
            // never chmod'd.
            assert_eq!(
                std::fs::metadata(&ls_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(gemini.path())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o755
            );
        }
    }
}
