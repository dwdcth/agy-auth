use super::models::Account;
use super::protobuf;
use base64::{engine::general_purpose, Engine as _};
use rusqlite::{Connection, OptionalExtension};
use std::path::{Path, PathBuf};

/// Directory names the Antigravity IDE may install under, in probe order.
/// Every platform looks for `User/globalStorage/state.vscdb` below one of
/// these inside its platform config root.
const IDE_INSTALL_DIRS: [&str; 2] = ["Antigravity IDE", "Antigravity"];

/// Full state-db path for one install directory below a platform config root
/// (e.g. `~/.config`, `%APPDATA%`, `~/Library/Application Support`). Pure
/// path assembly, kept separate from probing for cross-platform review.
fn state_vscdb_under(config_root: &Path, install_dir: &str) -> PathBuf {
    config_root
        .join(install_dir)
        .join("User")
        .join("globalStorage")
        .join("state.vscdb")
}

#[cfg(target_os = "macos")]
fn ide_db_path_candidates(home: &Path) -> Vec<PathBuf> {
    let app_support = home.join("Library").join("Application Support");
    IDE_INSTALL_DIRS
        .iter()
        .map(|dir| state_vscdb_under(&app_support, dir))
        .collect()
}

#[cfg(target_os = "windows")]
fn ide_db_path_candidates(appdata: &Path) -> Vec<PathBuf> {
    IDE_INSTALL_DIRS
        .iter()
        .map(|dir| state_vscdb_under(appdata, dir))
        .collect()
}

#[cfg(target_os = "linux")]
fn ide_db_path_candidates(home: &Path) -> Vec<PathBuf> {
    let config_root = linux_config_root(home);
    IDE_INSTALL_DIRS
        .iter()
        .map(|dir| state_vscdb_under(&config_root, dir))
        .collect()
}

/// XDG config root: `$XDG_CONFIG_HOME` when set to a non-blank value,
/// otherwise `~/.config`.
#[cfg(target_os = "linux")]
fn linux_config_root(home: &Path) -> PathBuf {
    linux_config_root_from(home, std::env::var("XDG_CONFIG_HOME").ok().as_deref())
}

/// Pure core of [`linux_config_root`], parameterized so tests never mutate
/// process-global environment variables (which would race parallel tests).
/// Compiled on every platform so the fallback logic is exercised by CI
/// cross-OS jobs too; outside Linux only the tests call it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn linux_config_root_from(home: &Path, xdg_config_home: Option<&str>) -> PathBuf {
    if let Some(xdg) = xdg_config_home.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(xdg);
    }
    home.join(".config")
}

pub fn get_default_ide_db_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let base: PathBuf = PathBuf::from(std::env::var("APPDATA").ok()?);

    #[cfg(not(target_os = "windows"))]
    let base: PathBuf = dirs::home_dir()?;

    ide_db_path_candidates(&base)
        .into_iter()
        .find(|path| path.exists())
}

/// Read and base64-decode a `antigravityUnifiedStateSync.*` topic blob from
/// the ItemTable; a missing row yields an empty topic.
fn read_unified_topic(conn: &Connection, key: &str, label: &str) -> Result<Vec<u8>, String> {
    let value = conn
        .query_row("SELECT value FROM ItemTable WHERE key = ?", [key], |row| {
            row.get::<_, String>(0)
        })
        .optional()
        .map_err(|e| format!("Failed to query {}: {}", label, e))?;

    match value {
        Some(value) => general_purpose::STANDARD
            .decode(value)
            .map_err(|e| format!("Failed to decode {} Base64: {}", label, e)),
        None => Ok(Vec::new()),
    }
}

pub fn inject_account_to_ide_db(db_path: &Path, account: &Account) -> Result<(), String> {
    let mut conn =
        Connection::open(db_path).map_err(|e| format!("Failed to open state database: {}", e))?;
    // The IDE holds the database lock while running; wait briefly instead of
    // failing instantly on SQLITE_BUSY.
    conn.busy_timeout(std::time::Duration::from_secs(3))
        .map_err(|e| format!("Failed to set state database busy timeout: {}", e))?;
    let tx = conn
        .transaction()
        .map_err(|e| format!("Failed to begin state database transaction: {}", e))?;

    // 1. Unified OAuth token: keep the IDE's other sentinel entries under the
    //    same key, replace only our own slot.
    let current_topic = read_unified_topic(
        &tx,
        "antigravityUnifiedStateSync.oauthToken",
        "Unified OAuth token",
    )?;
    let mut topic =
        protobuf::remove_unified_topic_entry(&current_topic, "oauthTokenInfoSentinelKey")?;

    let oauth_info = protobuf::create_oauth_info_with_metadata(
        &account.token.access_token,
        &account.token.refresh_token,
        account.token.expiry_timestamp,
        account.token.is_gcp_tos,
        account.token.id_token.as_deref(),
        Some(&account.email),
    );

    topic.extend(protobuf::create_unified_topic_entry(
        "oauthTokenInfoSentinelKey",
        &oauth_info,
    ));
    let topic_b64 = general_purpose::STANDARD.encode(&topic);

    // 2. User status: same sentinel discipline as the OAuth token — drop only
    //    `userStatusSentinelKey` and keep whatever else the IDE stored.
    let current_status = read_unified_topic(
        &tx,
        "antigravityUnifiedStateSync.userStatus",
        "Unified User Status",
    )?;
    let mut status_topic =
        protobuf::remove_unified_topic_entry(&current_status, "userStatusSentinelKey")?;
    let user_status_payload = protobuf::create_minimal_user_status_payload(&account.email);
    status_topic.extend(protobuf::create_unified_topic_entry(
        "userStatusSentinelKey",
        &user_status_payload,
    ));
    let status_b64 = general_purpose::STANDARD.encode(status_topic);

    tx.execute(
        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES (?, ?)",
        ["antigravityUnifiedStateSync.oauthToken", &topic_b64],
    )
    .map_err(|e| format!("Failed to write Unified OAuth token to db: {}", e))?;

    tx.execute(
        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES (?, ?)",
        ["antigravityUnifiedStateSync.userStatus", &status_b64],
    )
    .map_err(|e| format!("Failed to write User Status to db: {}", e))?;

    tx.execute(
        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES (?, ?)",
        ["antigravityOnboarding", "true"],
    )
    .map_err(|e| format!("Failed to write onboarding flag to db: {}", e))?;

    // One atomic commit covering all three keys: the IDE either sees the old
    // state or the fully injected one, never a half-written mixture.
    tx.commit()
        .map_err(|e| format!("Failed to commit state database transaction: {}", e))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_db_paths_cover_both_install_dirs() {
        let candidates = ide_db_path_candidates(Path::new("/home"));
        assert_eq!(candidates.len(), IDE_INSTALL_DIRS.len());
        for (candidate, install_dir) in candidates.iter().zip(IDE_INSTALL_DIRS) {
            assert!(
                candidate.ends_with(
                    Path::new(install_dir)
                        .join("User")
                        .join("globalStorage")
                        .join("state.vscdb")
                ),
                "candidate {} must point at {}'s state.vscdb",
                candidate.display(),
                install_dir
            );
        }
    }

    #[test]
    fn linux_config_root_prefers_non_blank_xdg_config_home() {
        let home = Path::new("/home/tester");
        assert_eq!(
            linux_config_root_from(home, Some("/custom/xdg")),
            PathBuf::from("/custom/xdg")
        );
        // Surrounding whitespace does not count as a value, only blanks do.
        assert_eq!(
            linux_config_root_from(home, Some("   ")),
            home.join(".config")
        );
        assert_eq!(linux_config_root_from(home, Some("")), home.join(".config"));
    }

    #[test]
    fn linux_config_root_falls_back_to_dot_config_without_xdg() {
        let home = Path::new("/home/tester");
        assert_eq!(linux_config_root_from(home, None), home.join(".config"));
    }

    #[test]
    fn injected_entries_keep_other_sentinels_under_both_keys() {
        let db = tempfile::NamedTempFile::new().unwrap();
        let conn = Connection::open(db.path()).unwrap();
        conn.execute_batch("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB NOT NULL)")
            .unwrap();
        drop(conn);

        let account = Account::new(
            "test-id".to_string(),
            "user@example.com".to_string(),
            super::super::models::TokenData::new(
                "ya29.access".to_string(),
                "1//0egyauth-test-refresh-token-xyz".to_string(),
                3600,
                Some("user@example.com".to_string()),
            ),
        );

        // Seed foreign sentinel entries under both unified keys plus noise.
        let seed = |key: &str, sentinel: &str| {
            let conn = Connection::open(db.path()).unwrap();
            let mut topic = protobuf::create_unified_topic_entry(
                sentinel,
                &[0x08, 0x2a], // arbitrary field-1 payload
            );
            topic.extend(protobuf::create_unified_topic_entry(
                "someOtherKey",
                &[0x08, 0x01],
            ));
            conn.execute(
                "INSERT INTO ItemTable (key, value) VALUES (?, ?)",
                rusqlite::params![key, general_purpose::STANDARD.encode(topic)],
            )
            .unwrap();
        };
        seed(
            "antigravityUnifiedStateSync.oauthToken",
            "oauthTokenInfoSentinelKey",
        );
        seed(
            "antigravityUnifiedStateSync.userStatus",
            "userStatusSentinelKey",
        );

        inject_account_to_ide_db(db.path(), &account).expect("injection succeeds");

        let conn = Connection::open(db.path()).unwrap();
        for key in [
            "antigravityUnifiedStateSync.oauthToken",
            "antigravityUnifiedStateSync.userStatus",
        ] {
            let blob: Vec<u8> = general_purpose::STANDARD
                .decode(
                    conn.query_row("SELECT value FROM ItemTable WHERE key = ?", [key], |row| {
                        row.get::<_, String>(0)
                    })
                    .unwrap(),
                )
                .unwrap();
            // The foreign sentinel entry survives the injection: its exact
            // encoding must still appear inside the stored topic.
            let other_entry = protobuf::create_unified_topic_entry("someOtherKey", &[0x08, 0x01]);
            assert!(
                blob.windows(other_entry.len()).any(|w| w == other_entry),
                "other sentinel entries under {} must be preserved",
                key
            );
        }

        let oauth_blob: Vec<u8> = general_purpose::STANDARD
            .decode(
                conn.query_row(
                    "SELECT value FROM ItemTable WHERE key = 'antigravityUnifiedStateSync.oauthToken'",
                    [],
                    |row| row.get::<_, String>(0),
                )
                .unwrap(),
            )
            .unwrap();
        assert_eq!(
            protobuf::extract_refresh_token_from_unified_oauth_token(&oauth_blob).as_deref(),
            Some("1//0egyauth-test-refresh-token-xyz")
        );

        let onboarding: String = conn
            .query_row(
                "SELECT value FROM ItemTable WHERE key = 'antigravityOnboarding'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(onboarding, "true");
    }
}
