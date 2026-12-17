use super::credential;
use super::ide_db;
use super::models::{Account, TokenData};
use super::oauth;
use super::protobuf;
use super::storage::{self, AccountUpsert};
use base64::{engine::general_purpose, Engine as _};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Concurrent network probes allowed during the JSON import network phase.
const IMPORT_CONCURRENCY: usize = 5;

#[derive(Debug, Clone)]
struct ImportEntry {
    email: Option<String>,
    name: Option<String>,
    refresh_token: String,
    tags: Vec<String>,
    notes: Option<String>,
    /// When importing a full Account payload, reuse token fields if refresh fails later? No — always refresh.
    token_override: Option<TokenData>,
}

#[derive(Debug, Default)]
pub struct ImportSummary {
    pub imported: Vec<Account>,
    pub failed: Vec<(String, String)>,
    /// Non-fatal issues (e.g. an email in the JSON that does not match the
    /// account the refresh token actually belongs to), rendered by the CLI.
    pub warnings: Vec<String>,
}

/// Best-effort subscription probe mapped to the batch-upsert tier shape.
async fn probe_tier(access_token: &str) -> Option<(String, Option<String>)> {
    let tier_info = oauth::fetch_tier(access_token).await.ok()?;
    Some((tier_info.tier, tier_info.name))
}

/// Resolve the authoritative email for an import. Google's verified address
/// wins; a non-empty hint that disagrees (ignoring case) yields a warning the
/// CLI renders; an absent Google address falls back to the hint. Returns the
/// email to store plus the optional warning.
fn reconcile_import_email(
    google_email: &str,
    email_hint: Option<&str>,
) -> (String, Option<String>) {
    let hint = email_hint.map(str::trim).filter(|s| !s.is_empty());
    let google_email = google_email.trim();
    if google_email.is_empty() {
        // Google returned no address (unexpected for the userinfo scope):
        // fall back to the hint instead of storing an empty email.
        return (hint.unwrap_or_default().to_string(), None);
    }
    // Google's OAuth response is the authoritative identity: a stale or
    // mistyped email in the imported JSON must never override the account
    // the refresh token actually belongs to.
    let warning = hint
        .filter(|hint| !hint.eq_ignore_ascii_case(google_email))
        .map(|hint| {
            format!(
                "Email mismatch: entry lists '{}' but the refresh token belongs to '{}'; using the Google-verified address",
                hint, google_email
            )
        });
    (google_email.to_string(), warning)
}

/// Network-only part of an import: token refresh, userinfo and the optional
/// tier probe. Performs no disk writes, so it is safe to run concurrently.
async fn prepare_import_entry(
    refresh_token: String,
    email_hint: Option<String>,
    name_hint: Option<String>,
    needs_tier: bool,
) -> Result<PreparedImport, String> {
    let refresh_token = refresh_token.trim().to_string();
    if refresh_token.is_empty() {
        return Err("refresh_token is empty".to_string());
    }

    let token_response = oauth::refresh_access_token(&refresh_token).await?;
    let user_info = oauth::get_user_info(&token_response.access_token).await?;

    let (email, warning) = reconcile_import_email(&user_info.email, email_hint.as_deref());
    let mut warnings = Vec::new();
    if let Some(warning) = warning {
        warnings.push(warning);
    }

    let name = name_hint
        .filter(|s| !s.trim().is_empty())
        .or_else(|| user_info.get_display_name());

    let final_refresh = token_response
        .refresh_token
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(refresh_token);

    let token = TokenData::new(
        token_response.access_token,
        final_refresh,
        token_response.expires_in,
        Some(email.clone()),
    )
    .with_oauth_metadata(token_response.oauth_client_key, token_response.id_token);

    // Best-effort: accounts that already carry a detected tier keep it (the
    // batch upsert only stores a tier when the account has none).
    let tier = if needs_tier {
        probe_tier(&token.access_token).await
    } else {
        None
    };

    Ok(PreparedImport {
        email,
        name,
        token,
        tier,
        warnings,
    })
}

#[derive(Debug)]
struct PreparedImport {
    email: String,
    name: Option<String>,
    token: TokenData,
    tier: Option<(String, Option<String>)>,
    warnings: Vec<String>,
}

/// Import the current Antigravity account from local OS / IDE / CLI credentials.
pub async fn import_from_local() -> Result<Account, String> {
    let (refresh_token, source) = discover_local_refresh_token()?;
    println!("Found local Antigravity credentials from: {}", source);

    // Sequential single-account path: prepare first, then decide on the tier
    // probe against the stored account (re-imports keep an existing tier).
    let prepared = prepare_import_entry(refresh_token, None, None, false).await?;
    let needs_tier = existing_account_lacks_tier(&prepared.email);
    let tier = if needs_tier {
        probe_tier(&prepared.token.access_token).await
    } else {
        None
    };

    let accounts = storage::upsert_accounts_batch(&[AccountUpsert {
        email: prepared.email,
        name: prepared.name,
        token: prepared.token,
        tags: None,
        notes: None,
        tier,
    }])
    .map_err(|e| format!("Failed to register account: {}", e))?;
    Ok(accounts
        .into_iter()
        .next()
        .expect("one entry yields one account"))
}

/// Whether the stored account matching `email` has no detected tier yet.
/// Unknown or missing accounts count as "needs a probe".
fn existing_account_lacks_tier(email: &str) -> bool {
    storage::list_accounts()
        .unwrap_or_default()
        .into_iter()
        .find(|acc| acc.email.eq_ignore_ascii_case(email))
        .map(|acc| acc.tier.is_none())
        .unwrap_or(true)
}

/// Import one or more accounts from a JSON file (or raw JSON string content path).
pub async fn import_from_json_file(path: &Path) -> Result<ImportSummary, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read JSON file '{}': {}", path.display(), e))?;
    import_from_json_content(&content, path.file_stem().and_then(|s| s.to_str())).await
}

pub async fn import_from_json_content(
    json_content: &str,
    filename_hint: Option<&str>,
) -> Result<ImportSummary, String> {
    let trimmed = json_content.trim();
    if trimmed.is_empty() {
        return Err("JSON content is empty".to_string());
    }

    let fallback_email = filename_hint
        .map(|s| s.replace("_at_", "@").replace("_AT_", "@"))
        .filter(|s| s.contains('@'));

    let entries = dedupe_by_refresh_token(collect_import_entries(trimmed, &fallback_email)?);
    if entries.is_empty() {
        return Err("No valid refresh_token found in JSON".to_string());
    }

    let total = entries.len();

    // Announce every entry up front so progress lines stay in file order even
    // though the network work below runs concurrently.
    for (index, entry) in entries.iter().enumerate() {
        let label = entry
            .email
            .clone()
            .unwrap_or_else(|| format!("entry #{}", index + 1));
        println!("[{}/{}] Importing {}...", index + 1, total, label);
    }

    // Accounts that already carry a detected tier keep it: skip their probe.
    // One read before any network work starts; the batch upsert below is the
    // second safety net (it only stores a tier when the account has none).
    let emails_with_tier: std::collections::HashSet<String> = storage::list_accounts()
        .unwrap_or_default()
        .into_iter()
        .filter(|acc| acc.tier.is_some())
        .map(|acc| acc.email.to_ascii_lowercase())
        .collect();

    // Phase 1 — bounded-concurrency network work (refresh + userinfo +
    // best-effort tier). Nothing writes to disk here, so there are no races.
    let semaphore = Arc::new(Semaphore::new(IMPORT_CONCURRENCY));
    let mut join_set = JoinSet::new();
    for (index, entry) in entries.iter().enumerate() {
        let semaphore = semaphore.clone();
        let refresh_token = entry.refresh_token.clone();
        let email_hint = entry.email.clone();
        let name_hint = entry.name.clone();
        let needs_tier = match &entry.email {
            Some(email) => !emails_with_tier.contains(&email.trim().to_ascii_lowercase()),
            None => true,
        };
        join_set.spawn(async move {
            let Ok(_permit) = semaphore.acquire().await else {
                return (
                    index,
                    Err("internal error: concurrency limit broken".to_string()),
                );
            };
            (
                index,
                prepare_import_entry(refresh_token, email_hint, name_hint, needs_tier).await,
            )
        });
    }

    let mut prepared: Vec<(usize, Result<PreparedImport, String>)> = Vec::with_capacity(total);
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(result) => prepared.push(result),
            // Task bodies are panic-free by construction; this is purely
            // defensive and carries no valid index (usize::MAX sorts last).
            Err(e) => prepared.push((usize::MAX, Err(format!("internal error: {}", e)))),
        }
    }
    prepared.sort_by_key(|(index, _)| *index);

    // Phase 2 — serial persistence. Every decision is made once, in file
    // order, and all writes funnel into a single batch upsert: each account
    // file is written exactly once and the index exactly once at the end.
    enum PersistAction {
        Register(AccountUpsert),
        Offline(AccountUpsert),
        Failed(String, String),
    }

    let mut actions = Vec::with_capacity(total);
    let mut warnings = Vec::new();
    for (index, outcome) in prepared {
        let label = entries
            .get(index)
            .and_then(|entry| entry.email.clone())
            .unwrap_or_else(|| format!("entry #{}", index.saturating_add(1)));
        let Some(entry) = entries.get(index) else {
            actions.push(PersistAction::Failed(
                label,
                "internal error: import task did not return a result".to_string(),
            ));
            continue;
        };

        match outcome {
            Ok(prepared_entry) => {
                warnings.extend(prepared_entry.warnings);
                actions.push(PersistAction::Register(AccountUpsert {
                    email: prepared_entry.email,
                    name: prepared_entry.name,
                    token: prepared_entry.token,
                    tags: Some(entry.tags.clone()).filter(|tags| !tags.is_empty()),
                    notes: entry.notes.clone(),
                    tier: prepared_entry.tier,
                }));
            }
            Err(refresh_err) => {
                // Last resort: persist the embedded TokenData with no network.
                match &entry.token_override {
                    Some(token) => {
                        let Some(email) = entry
                            .email
                            .clone()
                            .or_else(|| token.email.clone())
                            .filter(|s| !s.trim().is_empty())
                        else {
                            actions.push(PersistAction::Failed(
                                label,
                                format!(
                                    "Refresh failed ({}) and JSON entry has no email",
                                    refresh_err
                                ),
                            ));
                            continue;
                        };
                        actions.push(PersistAction::Offline(AccountUpsert {
                            email,
                            name: entry.name.clone(),
                            token: token.clone(),
                            tags: Some(entry.tags.clone()).filter(|tags| !tags.is_empty()),
                            notes: entry.notes.clone(),
                            tier: None,
                        }));
                    }
                    None => actions.push(PersistAction::Failed(label, refresh_err)),
                }
            }
        }
    }

    let upserts: Vec<AccountUpsert> = actions
        .iter()
        .filter_map(|action| match action {
            PersistAction::Register(upsert) | PersistAction::Offline(upsert) => {
                Some(upsert.clone())
            }
            PersistAction::Failed(_, _) => None,
        })
        .collect();
    let saved = storage::upsert_accounts_batch(&upserts)
        .map_err(|e| format!("Failed to save imported accounts: {}", e))?;

    // Phase 3 — ordered reporting.
    let mut saved_iter = saved.into_iter();
    let mut imported = Vec::new();
    let mut failed = Vec::new();
    for action in actions {
        match action {
            PersistAction::Register(_) => {
                let account = saved_iter
                    .next()
                    .expect("one saved account per register action");
                println!("  -> {}", account.email);
                imported.push(account);
            }
            PersistAction::Offline(_) => {
                let account = saved_iter
                    .next()
                    .expect("one saved account per offline action");
                println!("  -> {} (offline token)", account.email);
                imported.push(account);
            }
            PersistAction::Failed(label, err) => failed.push((label, err)),
        }
    }

    Ok(ImportSummary {
        imported,
        failed,
        warnings,
    })
}

fn discover_local_refresh_token() -> Result<(String, &'static str), String> {
    let mut errors = Vec::new();

    // 1) OS secret storage (Keychain / Credential Manager / secret-tool)
    match credential::read_antigravity_system_credential() {
        Ok(Some(cred)) => {
            if !cred.refresh_token.trim().is_empty() {
                return Ok((cred.refresh_token, "system credential store"));
            }
            errors.push("system credential store: empty refresh_token".to_string());
        }
        Ok(None) => errors.push("system credential store: not found".to_string()),
        Err(e) => errors.push(format!("system credential store: {}", e)),
    }

    // 2) AGY / Antigravity CLI oauth token file
    match read_cli_oauth_refresh_token() {
        Ok(Some(token)) => return Ok((token, "CLI oauth token file")),
        Ok(None) => errors.push("CLI oauth token file: not found".to_string()),
        Err(e) => errors.push(format!("CLI oauth token file: {}", e)),
    }

    // 3) Antigravity IDE state.vscdb
    match read_ide_db_refresh_token() {
        Ok(Some(token)) => return Ok((token, "IDE state.vscdb")),
        Ok(None) => errors.push("IDE state.vscdb: not found or empty".to_string()),
        Err(e) => errors.push(format!("IDE state.vscdb: {}", e)),
    }

    Err(format!(
        "Could not find a local Antigravity account. Tried:\n  - {}",
        errors.join("\n  - ")
    ))
}

fn read_cli_oauth_refresh_token() -> Result<Option<String>, String> {
    let home = dirs::home_dir().ok_or("Unable to get home directory")?;
    // On Linux, `credential::read_antigravity_system_credential()` has
    // already walked the language-server token files and the AGY CLI token
    // file (its keyring fallback chain covers both) before this function is
    // ever reached, so only the remaining `.gemini/antigravity`
    // compatibility path is probed here. Other platforms scan all
    // candidate files directly.
    #[cfg(target_os = "linux")]
    let candidates: Vec<std::path::PathBuf> =
        vec![home.join(".gemini/antigravity/antigravity-oauth-token")];

    #[cfg(not(target_os = "linux"))]
    let candidates: Vec<std::path::PathBuf> = {
        let mut files = super::credential::ls_token_file_candidates();
        files.push(home.join(".gemini/antigravity-cli/antigravity-oauth-token"));
        // Legacy compatibility path goes last so active slots win.
        files.push(home.join(".gemini/antigravity/antigravity-oauth-token"));
        files
    };

    for path in candidates {
        if !path.exists() {
            continue;
        }
        let content = fs::read_to_string(&path)
            .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
        let value: serde_json::Value = serde_json::from_str(&content)
            .map_err(|e| format!("Failed to parse {}: {}", path.display(), e))?;

        if let Some(token) = value
            .pointer("/token/refresh_token")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok(Some(token.to_string()));
        }
        if let Some(token) = value
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok(Some(token.to_string()));
        }
    }

    Ok(None)
}

fn read_ide_db_refresh_token() -> Result<Option<String>, String> {
    let Some(db_path) = ide_db::get_default_ide_db_path() else {
        return Ok(None);
    };

    // Read-only handle: importing must never create an empty state.vscdb
    // next to the IDE's own database, and the busy timeout keeps a running
    // IDE from failing the read instantly.
    let conn =
        rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("Failed to open IDE database: {}", e))?;
    conn.busy_timeout(std::time::Duration::from_secs(3))
        .map_err(|e| format!("Failed to set IDE database busy timeout: {}", e))?;

    let state_data: String = match conn.query_row(
        "SELECT value FROM ItemTable WHERE key = ?",
        ["antigravityUnifiedStateSync.oauthToken"],
        |row| row.get(0),
    ) {
        Ok(value) => value,
        Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
        Err(e) => return Err(format!("Failed to query IDE oauth token: {}", e)),
    };

    let blob = general_purpose::STANDARD
        .decode(state_data.trim())
        .map_err(|e| format!("Failed to base64-decode IDE oauth token: {}", e))?;

    Ok(protobuf::extract_refresh_token_from_unified_oauth_token(
        &blob,
    ))
}

/// Drop entries whose (already-trimmed) refresh token appeared earlier in the
/// list; the first occurrence in file order wins.
fn dedupe_by_refresh_token(entries: Vec<ImportEntry>) -> Vec<ImportEntry> {
    let mut seen = std::collections::HashSet::new();
    let mut entries = entries;
    entries.retain(|e| seen.insert(e.refresh_token.clone()));
    entries
}

fn collect_import_entries(
    json_content: &str,
    fallback_email: &Option<String>,
) -> Result<Vec<ImportEntry>, String> {
    // Parse exactly once and branch on the resulting shape: every supported
    // layout — simplified entries, full `Account` payloads (single or array),
    // camelCase `refreshToken` — is a JSON object, so one generic extractor
    // covers them all instead of re-parsing with several concrete types.
    let parsed: serde_json::Value =
        serde_json::from_str(json_content).map_err(|e| format!("JSON parse error: {}", e))?;

    let items: Vec<&serde_json::Value> = if let Some(arr) = parsed.as_array() {
        arr.iter().collect()
    } else if parsed.is_object() {
        vec![&parsed]
    } else {
        return Err("Unsupported JSON format (expected object or array)".to_string());
    };

    Ok(items
        .iter()
        .filter_map(|item| extract_import_entry(item, fallback_email))
        .collect())
}

/// Trimmed non-empty string value of a JSON field, if present.
fn trim_string_field(value: Option<&serde_json::Value>) -> Option<String> {
    value
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// Refresh token from any supported shape: flat snake_case / camelCase, or
/// nested under a `token` object in either casing. `trim_string_field` skips
/// blank values, so an empty top-level `"refresh_token": ""` never shadows a
/// real token nested in `token.refresh_token`.
fn extract_refresh_token_field(obj: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    ["refresh_token", "refreshToken"]
        .iter()
        .find_map(|key| trim_string_field(obj.get(*key)))
        .or_else(|| {
            obj.get("token")
                .and_then(|t| t.as_object())
                .and_then(|token| {
                    ["refresh_token", "refreshToken"]
                        .iter()
                        .find_map(|key| trim_string_field(token.get(*key)))
                })
        })
}

fn extract_import_entry(
    value: &serde_json::Value,
    fallback_email: &Option<String>,
) -> Option<ImportEntry> {
    let obj = value.as_object()?;

    let refresh_token = extract_refresh_token_field(obj)?;

    let email = trim_string_field(obj.get("email")).or_else(|| fallback_email.clone());
    let name = trim_string_field(obj.get("name"));
    let notes = trim_string_field(obj.get("notes"));

    // Tags: trim, drop blanks, and deduplicate case-insensitively via the
    // same merge rules the storage upsert applies.
    let raw_tags = obj
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|val| val.as_str())
                .map(ToOwned::to_owned)
                .collect::<Vec<String>>()
        })
        .unwrap_or_default();
    let mut tags = Vec::new();
    storage::merge_tags(&mut tags, &raw_tags);

    // Capture nested token if present for offline fallback
    let token_override = obj
        .get("token")
        .and_then(|v| serde_json::from_value::<TokenData>(v.clone()).ok());

    Some(ImportEntry {
        email,
        name,
        refresh_token,
        tags,
        notes,
        token_override,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN_A: &str = "1//0eaaaaaaaaaaaaaaaaaaaa";
    const TOKEN_B: &str = "1//0ebbbbbbbbbbbbbbbbbbbb";
    const TOKEN_C: &str = "1//0ecccccccccccccccccccc";

    #[test]
    fn simplified_single_object_and_array_both_parse() {
        let single = r#"{"email":" a@example.com ","refresh_token":"  1//0eaaaaaaaaaaaaaaaaaaaa  ","tags":["Work","work","  "]}"#;
        let entries = collect_import_entries(single, &None).unwrap();
        assert_eq!(entries.len(), 1);
        // Strings are trimmed; tags deduplicate case-insensitively.
        assert_eq!(entries[0].email.as_deref(), Some("a@example.com"));
        assert_eq!(entries[0].refresh_token, TOKEN_A);
        assert_eq!(entries[0].tags, vec!["Work"]);

        let arr = format!(
            r#"[{{"email":"a@example.com","refresh_token":"{A}"}},{{"refresh_token":"{B}"}}]"#,
            A = TOKEN_A,
            B = TOKEN_B
        );
        let entries = collect_import_entries(&arr, &None).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].email, None);
    }

    #[test]
    fn full_account_and_camel_case_formats_parse() {
        // Full Account export: the nested token is captured for the offline
        // fallback and every string field comes back trimmed.
        let account = serde_json::json!({
            "id": "some-uuid",
            "email": "a@example.com",
            "name": " A ",
            "tags": ["work"],
            "notes": " n ",
            "created_at": 0,
            "last_used": 0,
            "token": {
                "access_token": "ya29.access",
                "refresh_token": TOKEN_A,
                "expires_in": 3600,
                "expiry_timestamp": 123,
                "token_type": "Bearer",
                "email": "a@example.com"
            }
        })
        .to_string();
        let entries = collect_import_entries(&account, &None).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name.as_deref(), Some("A"));
        assert_eq!(entries[0].notes.as_deref(), Some("n"));
        assert!(entries[0].token_override.is_some());

        // camelCase variant, flat and nested.
        let camel = format!(
            r#"{{"email":"b@example.com","refreshToken":"{C}","token":{{"refreshToken":"{C}"}}}}"#,
            C = TOKEN_C
        );
        let entries = collect_import_entries(&camel, &None).unwrap();
        assert_eq!(entries[0].refresh_token, TOKEN_C);
    }

    #[test]
    fn filename_fallback_email_applies_and_bad_shapes_are_rejected() {
        let fallback = Some("a@example.com".to_string());
        let entries = collect_import_entries(
            r#"{"refresh_token":"1//0eaaaaaaaaaaaaaaaaaaaa"}"#,
            &fallback,
        )
        .unwrap();
        assert_eq!(entries[0].email.as_deref(), Some("a@example.com"));

        // A top-level scalar is an error; arrays of non-objects and an
        // object without a refresh token are simply skipped (as before).
        assert!(collect_import_entries("42", &None).is_err());
        assert!(collect_import_entries("[1,2]", &None).unwrap().is_empty());
        assert!(collect_import_entries(r#"{"no_token":true}"#, &None)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn reconcile_import_email_matching_hint_is_silent() {
        // Exact match and case-only differences are both agreement: no warning.
        let (email, warning) = reconcile_import_email("real@example.com", Some("real@example.com"));
        assert_eq!(email, "real@example.com");
        assert!(warning.is_none());

        let (email, warning) =
            reconcile_import_email("real@example.com", Some("  REAL@Example.COM "));
        assert_eq!(email, "real@example.com");
        assert!(warning.is_none());
    }

    #[test]
    fn reconcile_import_email_mismatch_keeps_google_address_and_warns() {
        let (email, warning) =
            reconcile_import_email("real@example.com", Some("stale@example.com"));
        assert_eq!(email, "real@example.com");
        let warning = warning.expect("a disagreeing hint must yield a warning");
        assert!(warning.contains("stale@example.com"), "{warning}");
        assert!(warning.contains("real@example.com"), "{warning}");
        assert!(warning.contains("Google-verified"), "{warning}");
    }

    #[test]
    fn reconcile_import_email_blank_or_missing_inputs() {
        // Google returned nothing: fall back to the hint (trimmed).
        let (email, warning) = reconcile_import_email("   ", Some(" hint@example.com "));
        assert_eq!(email, "hint@example.com");
        assert!(warning.is_none());

        // Neither side has an address: empty email, still no warning.
        let (email, warning) = reconcile_import_email("", None);
        assert_eq!(email, "");
        assert!(warning.is_none());

        // A blank hint never warns even when Google's address exists.
        let (email, warning) = reconcile_import_email("real@example.com", Some("  "));
        assert_eq!(email, "real@example.com");
        assert!(warning.is_none());
    }

    #[test]
    fn duplicate_refresh_tokens_with_padding_are_deduped_after_trim() {
        // Three entries where the first two are the same token modulo
        // surrounding whitespace: collection trims them equal, dedupe keeps
        // the first (with its email) and drops the rest.
        let json = format!(
            r#"[
                {{"email":"a@example.com","refresh_token":"  {A}  "}},
                {{"email":"dup@example.com","refresh_token":"{A}"}},
                {{"refresh_token":"{B}"}}
            ]"#,
            A = TOKEN_A,
            B = TOKEN_B
        );
        let entries = dedupe_by_refresh_token(collect_import_entries(&json, &None).unwrap());
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].refresh_token, TOKEN_A);
        // The survivor is the first occurrence: its email is kept.
        assert_eq!(entries[0].email.as_deref(), Some("a@example.com"));
        assert_eq!(entries[1].refresh_token, TOKEN_B);
    }
}
