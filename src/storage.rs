use super::fs_util;
use super::models::{Account, AccountIndex, AccountSummary, TokenData};
use std::fs;
use std::path::{Path, PathBuf};

const DATA_DIR: &str = ".agy_auth";
const ACCOUNTS_INDEX: &str = "accounts.json";
const ACCOUNTS_DIR: &str = "accounts";

// All storage entry points delegate to these `*_for(home)` variants so tests
// can drive the full logic against a `tempfile::tempdir()` home; the public
// API always resolves the real home directory. The data / accounts directories
// are created owner-only (0700) via fs_util::ensure_private_dir.

fn data_dir_for(home: &Path) -> Result<PathBuf, String> {
    let path = home.join(DATA_DIR);
    fs_util::ensure_private_dir(&path)?;
    Ok(path)
}

fn accounts_dir_for(home: &Path) -> Result<PathBuf, String> {
    let path = data_dir_for(home)?.join(ACCOUNTS_DIR);
    fs_util::ensure_private_dir(&path)?;
    Ok(path)
}

fn index_path_for(home: &Path) -> Result<PathBuf, String> {
    Ok(data_dir_for(home)?.join(ACCOUNTS_INDEX))
}

/// Resolve an account file path after rejecting path-traversing IDs.
fn account_path_for(home: &Path, account_id: &str) -> Result<PathBuf, String> {
    fs_util::validate_account_id(account_id)?;
    Ok(accounts_dir_for(home)?.join(format!("{}.json", account_id)))
}

pub fn load_account_index() -> Result<AccountIndex, String> {
    let home = dirs::home_dir().ok_or("Unable to get home directory")?;
    load_account_index_for(&home)
}

fn load_account_index_for(home: &Path) -> Result<AccountIndex, String> {
    let path = index_path_for(home)?;
    if !path.exists() {
        return Ok(AccountIndex::new());
    }

    let content = fs::read_to_string(&path).map_err(|e| format!("Failed to read index: {}", e))?;
    serde_json::from_str(&content).map_err(|e| format!("Failed to parse index: {}", e))
}

pub fn save_account_index(index: &AccountIndex) -> Result<(), String> {
    let home = dirs::home_dir().ok_or("Unable to get home directory")?;
    save_account_index_for(&home, index)
}

fn save_account_index_for(home: &Path, index: &AccountIndex) -> Result<(), String> {
    let path = index_path_for(home)?;
    let content = serde_json::to_string_pretty(index)
        .map_err(|e| format!("Failed to serialize index: {}", e))?;
    fs_util::atomic_write_private(&path, content.as_bytes())
}

pub fn load_account(account_id: &str) -> Result<Account, String> {
    let home = dirs::home_dir().ok_or("Unable to get home directory")?;
    load_account_for(&home, account_id)
}

fn load_account_for(home: &Path, account_id: &str) -> Result<Account, String> {
    let path = account_path_for(home, account_id)?;
    if !path.exists() {
        return Err(format!("Account not found: {}", account_id));
    }

    let content =
        fs::read_to_string(&path).map_err(|e| format!("Failed to read account file: {}", e))?;
    serde_json::from_str(&content).map_err(|e| format!("Failed to parse account: {}", e))
}

pub fn save_account(account: &Account) -> Result<(), String> {
    let home = dirs::home_dir().ok_or("Unable to get home directory")?;
    save_account_for(&home, account)
}

fn save_account_for(home: &Path, account: &Account) -> Result<(), String> {
    let path = account_path_for(home, &account.id)?;
    let content = serde_json::to_string_pretty(account)
        .map_err(|e| format!("Failed to serialize account: {}", e))?;
    fs_util::atomic_write_private(&path, content.as_bytes())
}

pub fn delete_account(account_id: &str) -> Result<(), String> {
    let home = dirs::home_dir().ok_or("Unable to get home directory")?;
    delete_account_for(&home, account_id)
}

fn delete_account_for(home: &Path, account_id: &str) -> Result<(), String> {
    let path = account_path_for(home, account_id)?;
    if path.exists() {
        let _ = fs::remove_file(path);
    }

    let mut index = load_account_index_for(home)?;
    index.accounts.retain(|acc| acc.id != account_id);
    if index.current_account_id.as_deref() == Some(account_id) {
        index.current_account_id = None;
    }
    save_account_index_for(home, &index)?;

    Ok(())
}

pub fn list_accounts() -> Result<Vec<Account>, String> {
    let home = dirs::home_dir().ok_or("Unable to get home directory")?;
    list_accounts_for(&home)
}

fn list_accounts_for(home: &Path) -> Result<Vec<Account>, String> {
    let index = load_account_index_for(home)?;
    let mut list = Vec::new();
    for summary in index.accounts {
        // A stale, missing, or corrupt account file must not drift silently:
        // warn so the index and the accounts directory stay observable.
        match load_account_for(home, &summary.id) {
            Ok(acc) => list.push(acc),
            Err(e) => eprintln!(
                "Warning: skipping account {} ({}): {}",
                summary.email, summary.id, e
            ),
        }
    }
    Ok(list)
}

pub fn get_current_account_id() -> Option<String> {
    load_account_index()
        .ok()
        .and_then(|idx| idx.current_account_id)
}

pub fn set_current_account_id(account_id: &str) -> Result<(), String> {
    let mut index = load_account_index()?;
    index.current_account_id = Some(account_id.to_string());
    save_account_index(&index)
}

pub fn upsert_account(
    email: String,
    name: Option<String>,
    token: TokenData,
) -> Result<Account, String> {
    let home = dirs::home_dir().ok_or("Unable to get home directory")?;
    upsert_account_for(&home, email, name, token)
}

/// One pending account write for `upsert_accounts_batch`.
///
/// Metadata fields follow the import rules: `tags` is merged into the stored
/// tags (each tag trimmed, blanks dropped, deduplicated case-insensitively,
/// appended), `notes` replaces only when `Some`, and `tier` is stored only
/// when the account does not carry a detected tier yet.
#[derive(Debug, Clone)]
pub struct AccountUpsert {
    pub email: String,
    pub name: Option<String>,
    pub token: TokenData,
    pub tags: Option<Vec<String>>,
    pub notes: Option<String>,
    /// (tier id, display name) from a best-effort subscription probe.
    pub tier: Option<(String, Option<String>)>,
}

/// Upsert many accounts with exactly one write per touched account file and a
/// single `accounts.json` index write at the end, so batch imports neither
/// race on the index nor rewrite every file O(N) times. Entries are applied
/// in order; when two entries resolve to the same account the last one wins
/// on disk while each caller still observes the state after its own entry.
pub fn upsert_accounts_batch(upserts: &[AccountUpsert]) -> Result<Vec<Account>, String> {
    let home = dirs::home_dir().ok_or("Unable to get home directory")?;
    upsert_accounts_batch_for(&home, upserts)
}

fn upsert_accounts_batch_for(
    home: &Path,
    upserts: &[AccountUpsert],
) -> Result<Vec<Account>, String> {
    if upserts.is_empty() {
        return Ok(Vec::new());
    }

    let mut index = load_account_index_for(home)?;
    // Final state per touched account id; every id is written to disk once.
    let mut touched: std::collections::HashMap<String, Account> = std::collections::HashMap::new();

    let mut results = Vec::with_capacity(upserts.len());
    for upsert in upserts {
        let matching_id = index
            .accounts
            .iter()
            .find(|acc| acc.email.eq_ignore_ascii_case(&upsert.email))
            .map(|acc| acc.id.clone());
        let account_id = matching_id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

        let mut account = match touched.get(&account_id) {
            Some(existing) => existing.clone(),
            None => load_account_for(home, &account_id).unwrap_or_else(|_| {
                Account::new(
                    account_id.clone(),
                    upsert.email.clone(),
                    upsert.token.clone(),
                )
            }),
        };
        account.token = upsert.token.clone();
        // An absent or blank name must not wipe the display name a previous
        // import already stored; only a concrete name replaces it.
        if let Some(name) = upsert
            .name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            account.name = Some(name.to_string());
        }
        account.update_last_used();
        // Tags merge instead of replace: re-importing an account must never
        // wipe tags it already carries, and duplicates are case-insensitive.
        merge_tags(&mut account.tags, upsert.tags.as_deref().unwrap_or(&[]));
        if let Some(notes) = &upsert.notes {
            account.notes = Some(notes.clone());
        }
        if let Some((tier, tier_name)) = &upsert.tier {
            if account.tier.is_none() {
                account.tier = Some(tier.clone());
                account.tier_name = tier_name.clone();
                account.tier_updated_at = Some(chrono::Utc::now().timestamp());
            }
        }

        // Update the matching index entry in place so the row order shown by
        // `agy-auth list` stays stable; only genuinely new accounts get appended.
        // `summary.name` mirrors the account file: the upsert never erases it.
        if let Some(summary) = index.accounts.iter_mut().find(|acc| acc.id == account_id) {
            summary.email = upsert.email.clone();
            summary.name = account.name.clone();
            summary.created_at = account.created_at;
            summary.last_used = account.last_used;
        } else {
            index.accounts.push(AccountSummary {
                id: account_id.clone(),
                email: upsert.email.clone(),
                name: account.name.clone(),
                created_at: account.created_at,
                last_used: account.last_used,
            });
        }

        results.push(account.clone());
        touched.insert(account_id, account);
    }

    // Persist only after every entry has been applied in memory: the index is
    // written last, so it can never reference an account file that failed to save.
    for account in touched.values() {
        save_account_for(home, account)?;
    }
    save_account_index_for(home, &index)?;

    Ok(results)
}

/// Merge `incoming` tags into `existing`: each tag is trimmed, blanks are
/// dropped, and a tag is appended only when no case-insensitive match is
/// already present (first-seen casing wins). Shared by the batch upsert and
/// the import collector so both dedupe identically.
pub fn merge_tags(existing: &mut Vec<String>, incoming: &[String]) {
    for tag in incoming {
        let tag = tag.trim();
        if tag.is_empty() {
            continue;
        }
        if !existing.iter().any(|kept| kept.eq_ignore_ascii_case(tag)) {
            existing.push(tag.to_string());
        }
    }
}

fn upsert_account_for(
    home: &Path,
    email: String,
    name: Option<String>,
    token: TokenData,
) -> Result<Account, String> {
    let results = upsert_accounts_batch_for(
        home,
        &[AccountUpsert {
            email,
            name,
            token,
            tags: None,
            notes: None,
            tier: None,
        }],
    )?;
    Ok(results
        .into_iter()
        .next()
        .expect("one entry yields one account"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_token() -> TokenData {
        TokenData::new(
            "access-token".to_string(),
            "1//refresh-token".to_string(),
            3600,
            Some("user@example.com".to_string()),
        )
    }

    #[test]
    fn upsert_appends_new_accounts_and_updates_existing_in_place() {
        let home = tempfile::tempdir().unwrap();
        let first = upsert_account_for(
            home.path(),
            "a@example.com".into(),
            Some("A".into()),
            sample_token(),
        )
        .unwrap();
        upsert_account_for(home.path(), "b@example.com".into(), None, sample_token()).unwrap();

        let index = load_account_index_for(home.path()).unwrap();
        let order: Vec<String> = index.accounts.iter().map(|s| s.email.clone()).collect();
        assert_eq!(order, vec!["a@example.com", "b@example.com"]);

        // Re-upserting the first account keeps its row position and creation
        // timestamp instead of moving it to the end of the list.
        upsert_account_for(
            home.path(),
            "a@example.com".into(),
            Some("A2".into()),
            sample_token(),
        )
        .unwrap();
        let index = load_account_index_for(home.path()).unwrap();
        assert_eq!(index.accounts.len(), 2);
        assert_eq!(index.accounts[0].id, first.id);
        assert_eq!(index.accounts[0].email, "a@example.com");
        assert_eq!(index.accounts[0].name.as_deref(), Some("A2"));
        assert_eq!(index.accounts[0].created_at, first.created_at);
    }

    #[test]
    fn email_matching_is_case_insensitive() {
        let home = tempfile::tempdir().unwrap();
        let first =
            upsert_account_for(home.path(), "A@Example.com".into(), None, sample_token()).unwrap();
        let second =
            upsert_account_for(home.path(), "a@example.com".into(), None, sample_token()).unwrap();
        assert_eq!(first.id, second.id);
        let index = load_account_index_for(home.path()).unwrap();
        assert_eq!(index.accounts.len(), 1);
    }

    #[test]
    fn batch_upsert_applies_metadata_rules_once_per_account() {
        let home = tempfile::tempdir().unwrap();
        let upserts = vec![
            AccountUpsert {
                email: "a@example.com".into(),
                name: Some("A".into()),
                token: sample_token(),
                tags: Some(vec!["work".into()]),
                notes: Some("note".into()),
                tier: Some(("pro".into(), Some("Google AI Pro".into()))),
            },
            // Same email, different refresh token: the last entry wins on disk
            // while empty/absent metadata must not clobber the earlier values.
            AccountUpsert {
                email: "a@example.com".into(),
                name: None,
                token: TokenData::new(
                    "access-token-2".into(),
                    "1//refresh-token-2".into(),
                    3600,
                    Some("a@example.com".into()),
                ),
                tags: Some(Vec::new()),
                notes: None,
                tier: Some(("ultra".into(), None)),
            },
        ];

        let results = upsert_accounts_batch_for(home.path(), &upserts).unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].tags, vec!["work"]);
        assert_eq!(results[0].notes.as_deref(), Some("note"));
        assert_eq!(results[0].tier.as_deref(), Some("pro"));
        assert_eq!(results[0].tier_name.as_deref(), Some("Google AI Pro"));
        assert_eq!(results[0].token.access_token, "access-token");
        assert_eq!(results[1].token.access_token, "access-token-2");

        // Empty tags / absent notes / already-set tier are preserved.
        assert_eq!(results[1].tags, vec!["work"]);
        assert_eq!(results[1].notes.as_deref(), Some("note"));
        assert_eq!(results[1].tier.as_deref(), Some("pro"));

        // A later `name: None` must not erase the display name stored earlier.
        assert_eq!(results[0].name.as_deref(), Some("A"));
        assert_eq!(results[1].name.as_deref(), Some("A"));

        // One account on disk with the final state, one index row.
        let index = load_account_index_for(home.path()).unwrap();
        assert_eq!(index.accounts.len(), 1);
        assert_eq!(index.accounts[0].name.as_deref(), Some("A"));
        let saved = load_account_for(home.path(), &results[1].id).unwrap();
        assert_eq!(saved.token.refresh_token, "1//refresh-token-2");
        assert_eq!(saved.tags, vec!["work"]);
        assert_eq!(saved.tier.as_deref(), Some("pro"));
        assert_eq!(saved.name.as_deref(), Some("A"));
    }

    #[test]
    fn batch_upsert_merges_tags_case_insensitively() {
        let home = tempfile::tempdir().unwrap();
        upsert_accounts_batch_for(
            home.path(),
            &[AccountUpsert {
                email: "a@example.com".into(),
                name: None,
                token: sample_token(),
                tags: Some(vec!["  work  ".into(), "Team".into()]),
                notes: None,
                tier: None,
            }],
        )
        .unwrap();

        // Re-import with overlapping (case/whitespace variants), blank and
        // duplicate tags: existing tags survive, only genuinely new ones are
        // appended, once each.
        let merged = upsert_accounts_batch_for(
            home.path(),
            &[AccountUpsert {
                email: "A@Example.com".into(),
                name: None,
                token: sample_token(),
                tags: Some(vec![
                    "WORK".into(),
                    " ".into(),
                    String::new(),
                    "personal".into(),
                    "Personal".into(),
                ]),
                notes: None,
                tier: None,
            }],
        )
        .unwrap();

        assert_eq!(merged[0].tags, vec!["work", "Team", "personal"]);
    }

    #[test]
    fn batch_upsert_appends_new_accounts_in_order() {
        let home = tempfile::tempdir().unwrap();
        let upserts = vec![
            AccountUpsert {
                email: "a@example.com".into(),
                name: None,
                token: sample_token(),
                tags: None,
                notes: None,
                tier: None,
            },
            AccountUpsert {
                email: "b@example.com".into(),
                name: None,
                token: sample_token(),
                tags: None,
                notes: None,
                tier: None,
            },
        ];
        let results = upsert_accounts_batch_for(home.path(), &upserts).unwrap();
        assert_eq!(results.len(), 2);
        let index = load_account_index_for(home.path()).unwrap();
        let order: Vec<String> = index.accounts.iter().map(|s| s.email.clone()).collect();
        assert_eq!(order, vec!["a@example.com", "b@example.com"]);
    }

    #[test]
    fn path_traversing_account_ids_are_rejected() {
        let home = tempfile::tempdir().unwrap();
        for bad in ["", "a/b", "a\\b", "..", "../x", "a/../b"] {
            assert!(load_account_for(home.path(), bad).is_err(), "{:?}", bad);
            assert!(delete_account_for(home.path(), bad).is_err(), "{:?}", bad);
            let account = Account::new(bad.to_string(), "e@x.com".into(), sample_token());
            assert!(
                save_account_for(home.path(), &account).is_err(),
                "{:?}",
                bad
            );
        }
        // Nothing escaped the accounts directory.
        let index = load_account_index_for(home.path()).unwrap();
        assert!(index.accounts.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn data_dirs_and_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let account =
            upsert_account_for(home.path(), "a@example.com".into(), None, sample_token()).unwrap();

        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&home.path().join(DATA_DIR)), 0o700);
        assert_eq!(mode(&home.path().join(DATA_DIR).join(ACCOUNTS_DIR)), 0o700);
        assert_eq!(
            mode(&account_path_for(home.path(), &account.id).unwrap()),
            0o600
        );
        assert_eq!(mode(&index_path_for(home.path()).unwrap()), 0o600);
    }

    #[test]
    fn delete_clears_current_account_and_corrupt_files_are_skipped() {
        let home = tempfile::tempdir().unwrap();
        let a =
            upsert_account_for(home.path(), "a@example.com".into(), None, sample_token()).unwrap();
        let b =
            upsert_account_for(home.path(), "b@example.com".into(), None, sample_token()).unwrap();

        let mut index = load_account_index_for(home.path()).unwrap();
        index.current_account_id = Some(a.id.clone());
        save_account_index_for(home.path(), &index).unwrap();

        delete_account_for(home.path(), &a.id).unwrap();
        let index = load_account_index_for(home.path()).unwrap();
        assert_eq!(index.accounts.len(), 1);
        assert_eq!(index.current_account_id, None);

        // A corrupt account file is warned about and skipped, not fatal.
        std::fs::write(account_path_for(home.path(), &b.id).unwrap(), "{broken").unwrap();
        let listed = list_accounts_for(home.path()).unwrap();
        assert!(listed.is_empty());
    }
}
