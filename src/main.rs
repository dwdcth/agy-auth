mod credential;
mod fs_util;
mod google_accounts;
mod ide_db;
mod import;
mod models;
mod oauth;
mod protobuf;
mod storage;

use clap::{Parser, Subcommand};
use colored::*;
use models::{Account, TokenData};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use tabled::{Table, Tabled};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

fn color_tier(tier: &str) -> colored::ColoredString {
    match tier {
        "ultra" => tier.bright_magenta().bold(),
        "pro" => tier.bright_cyan(),
        "free" => tier.white(),
        other => other.normal(),
    }
}

#[derive(Parser)]
#[command(name = "agy-auth")]
#[command(author, version, about = "AGY CLI Multi-Account Management Tool", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// List all Antigravity/AGY accounts
    #[command(alias = "ls")]
    List {
        /// Output machine-readable JSON (never includes tokens)
        #[arg(long)]
        json: bool,
    },

    /// Add a new account (using interactive browser login or refresh token)
    #[command(alias = "login")]
    Add {
        /// Optional: Google OAuth refresh token. If not provided, starts interactive browser login.
        refresh_token: Option<String>,

        /// Read the refresh token from stdin (safer than a CLI argument)
        #[arg(long, conflicts_with = "refresh_token")]
        stdin: bool,
    },

    /// Import accounts from local Antigravity credentials or a JSON file
    Import {
        /// Path to a JSON file to import (cockpit/agy-auth export formats supported)
        path: Option<PathBuf>,

        /// Import the currently logged-in Antigravity / AGY account from this machine
        #[arg(long, short = 'l', conflicts_with = "path")]
        local: bool,
    },

    /// Switch active account
    #[command(alias = "use")]
    Switch {
        /// The account ID, Email, or row number from `agy-auth list`
        account: Option<String>,
    },

    /// Show the currently active account details
    #[command(alias = "whoami")]
    Current {
        /// Output machine-readable JSON (never includes tokens)
        #[arg(long)]
        json: bool,
    },

    /// Delete an account from the local registry
    #[command(alias = "remove")]
    Delete {
        /// The account ID, Email, or row number from `agy-auth list`
        account: String,

        /// Skip the interactive deletion confirmation
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Add a tag to one or more accounts
    Tag {
        /// Apply the tag to ALL accounts
        #[arg(long, conflicts_with = "ids")]
        all: bool,

        /// Comma-separated account IDs (row numbers from `agy-auth list`), e.g. 1,3,5
        #[arg(long = "id", value_delimiter = ',', required_unless_present_any = ["all", "account"])]
        ids: Vec<usize>,

        /// Target a single account by Email / UUID / row number
        #[arg(long, conflicts_with_all = ["all", "ids"])]
        account: Option<String>,

        /// The tag to add; an empty value clears all tags instead
        tag: String,

        /// Remove the tag (case-insensitive) instead of adding it
        #[arg(long)]
        remove: bool,
    },

    /// Detect or set the subscription tier (free / pro / ultra) of accounts
    #[command(alias = "plan")]
    Tier {
        /// The account ID, Email, or row number from `agy-auth list`. Omit to refresh ALL accounts.
        account: Option<String>,

        /// Manually set the tier instead of auto-detecting (e.g. free, pro, ultra)
        #[arg(long, short = 's', requires = "account")]
        set: Option<String>,

        /// Clear the stored tier of the account
        #[arg(long, requires = "account", conflicts_with = "set")]
        clear: bool,
    },
}

#[derive(Tabled)]
struct AccountDisplay {
    #[tabled(rename = "ID")]
    num: usize,
    #[tabled(rename = "Active")]
    active: String,
    #[tabled(rename = "Name")]
    name: String,
    #[tabled(rename = "Email")]
    email: String,
    #[tabled(rename = "Tier")]
    tier: String,
    #[tabled(rename = "Tags")]
    tags: String,
    #[tabled(rename = "UUID")]
    uuid: String,
}

/// JSON projection of an account for `list --json` / `current --json`.
/// Deliberately excludes every credential field (`token`, `access_token`,
/// `refresh_token`, `id_token`): CLI JSON output must never leak secrets.
#[derive(serde::Serialize)]
struct AccountJsonView {
    /// 1-based row number as shown by `agy-auth list` (omitted in `current --json`).
    #[serde(skip_serializing_if = "Option::is_none")]
    index: Option<usize>,
    id: String,
    active: bool,
    email: String,
    name: Option<String>,
    tier: Option<String>,
    tier_name: Option<String>,
    tags: Vec<String>,
    notes: Option<String>,
    created_at: i64,
    last_used: i64,
}

impl AccountJsonView {
    fn from_account(account: &Account, active: bool, index: Option<usize>) -> Self {
        Self {
            index,
            id: account.id.clone(),
            active,
            email: account.email.clone(),
            name: account.name.clone(),
            tier: account.tier.clone(),
            tier_name: account.tier_name.clone(),
            tags: account.tags.clone(),
            notes: account.notes.clone(),
            created_at: account.created_at,
            last_used: account.last_used,
        }
    }
}

/// Resolve an account reference (exact UUID, case-insensitive email, or 1-based
/// row number from `agy-auth list`) to the account itself.
fn resolve_account<'a>(accounts: &'a [Account], reference: &str) -> anyhow::Result<&'a Account> {
    if accounts.is_empty() {
        return Err(anyhow::anyhow!(
            "No registered accounts found. Please add an account using `agy-auth add` first."
        ));
    }
    let reference = reference.trim();
    if reference.is_empty() {
        return Err(anyhow::anyhow!("Account reference is empty"));
    }
    if let Some(acc) = accounts.iter().find(|acc| acc.id == reference) {
        return Ok(acc);
    }
    if let Some(acc) = accounts
        .iter()
        .find(|acc| acc.email.eq_ignore_ascii_case(reference))
    {
        return Ok(acc);
    }
    if let Ok(n) = reference.parse::<usize>() {
        if (1..=accounts.len()).contains(&n) {
            return Ok(&accounts[n - 1]);
        }
        return Err(anyhow::anyhow!(
            "Invalid account ID {}: valid range is 1-{} (see `agy-auth list`)",
            n,
            accounts.len()
        ));
    }
    Err(anyhow::anyhow!(
        "Account not found matching: '{}'",
        reference
    ))
}

// Single-threaded runtime: all spawned work is network/disk-bound (OAuth
// probes, callback connections), so the multi-thread scheduler buys nothing
// and the `rt-multi-thread` feature stays out of the dependency tree.
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    let cli = Cli::parse();

    match run(cli).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{} {}", "Error:".red(), e);
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Commands::List { json } => list_accounts(json).await,
        Commands::Add {
            refresh_token,
            stdin,
        } => add_account(refresh_token, stdin).await,
        Commands::Import { path, local } => import_accounts(path, local).await,
        Commands::Switch { account } => switch_account(account.as_deref()).await,
        Commands::Current { json } => show_current_account(json).await,
        Commands::Delete { account, yes } => delete_account(&account, yes).await,
        Commands::Tag {
            all,
            ids,
            account,
            tag,
            remove,
        } => tag_command(all, &ids, account.as_deref(), &tag, remove),
        Commands::Tier {
            account,
            set,
            clear,
        } => tier_command(account.as_deref(), set.as_deref(), clear).await,
    }
}

async fn import_accounts(path: Option<PathBuf>, local: bool) -> anyhow::Result<()> {
    enum ImportMode {
        Local,
        Json(PathBuf),
    }

    let mode = if local {
        ImportMode::Local
    } else if let Some(path) = path {
        ImportMode::Json(path)
    } else {
        use dialoguer::{theme::ColorfulTheme, Select};

        let items = [
            "Local Antigravity / AGY account (system keychain, CLI token, or IDE DB)",
            "JSON file",
        ];
        let selection = Select::with_theme(&ColorfulTheme::default())
            .with_prompt("Select import source")
            .default(0)
            .items(&items)
            .interact_opt()
            .map_err(|e| anyhow::anyhow!("Failed to read selection: {}", e))?;

        match selection {
            Some(0) => ImportMode::Local,
            Some(1) => {
                let path: String = dialoguer::Input::with_theme(&ColorfulTheme::default())
                    .with_prompt("Path to JSON file")
                    .interact_text()
                    .map_err(|e| anyhow::anyhow!("Failed to read path: {}", e))?;
                ImportMode::Json(normalize_input_path(&path, dirs::home_dir().as_deref()))
            }
            _ => {
                println!("Import cancelled.");
                return Ok(());
            }
        }
    };

    match mode {
        ImportMode::Local => {
            println!("Importing local Antigravity account...");
            let account = import::import_from_local()
                .await
                .map_err(|e| anyhow::anyhow!(e))?;
            println!(
                "{} Imported account: {}",
                "Success:".green().bold(),
                account.email.bright_green()
            );
            println!(
                "Use `agy-auth switch {}` to make it active.",
                account.email.cyan()
            );
        }
        ImportMode::Json(path) => {
            if !path.exists() {
                return Err(anyhow::anyhow!("JSON file not found: {}", path.display()));
            }
            println!("Importing from JSON: {}", path.display());
            let summary = import::import_from_json_file(&path)
                .await
                .map_err(|e| anyhow::anyhow!(e))?;

            if summary.imported.is_empty() && summary.failed.is_empty() {
                println!("No accounts imported.");
            } else {
                println!(
                    "{} Imported {} account(s).",
                    "Success:".green().bold(),
                    summary.imported.len()
                );
                for acc in &summary.imported {
                    println!("  + {}", acc.email.bright_green());
                }
            }

            if !summary.failed.is_empty() {
                println!(
                    "{} {} account(s) failed:",
                    "Warning:".yellow().bold(),
                    summary.failed.len()
                );
                for (label, err) in &summary.failed {
                    println!("  - {}: {}", label, err);
                }
            }

            if !summary.warnings.is_empty() {
                for warning in &summary.warnings {
                    println!("{} {}", "Warning:".yellow().bold(), warning);
                }
            }

            if let Some(first) = summary.imported.first() {
                println!(
                    "Use `agy-auth switch {}` to make an account active.",
                    first.email.cyan()
                );
            }
        }
    }

    Ok(())
}

/// Normalize an interactively entered path: trim whitespace, strip one pair of
/// surrounding quotes, and expand a leading `~` / `~/` against `home`.
fn normalize_input_path(raw: &str, home: Option<&std::path::Path>) -> PathBuf {
    let trimmed = raw.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| {
            trimmed
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        })
        .unwrap_or(trimmed);
    if let Some(home) = home {
        if unquoted == "~" {
            return home.to_path_buf();
        }
        if let Some(rest) = unquoted.strip_prefix("~/") {
            return home.join(rest);
        }
    }
    PathBuf::from(unquoted)
}

async fn list_accounts(json: bool) -> anyhow::Result<()> {
    let accounts = storage::list_accounts().map_err(|e| anyhow::anyhow!(e))?;
    let current_id = storage::get_current_account_id();

    if json {
        let views: Vec<AccountJsonView> = accounts
            .iter()
            .enumerate()
            .map(|(idx, acc)| {
                AccountJsonView::from_account(
                    acc,
                    Some(acc.id.clone()) == current_id,
                    Some(idx + 1),
                )
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&views)?);
        return Ok(());
    }

    let display_list: Vec<AccountDisplay> = accounts
        .into_iter()
        .enumerate()
        .map(|(idx, acc)| {
            let active = if Some(acc.id.clone()) == current_id {
                "  *  ".green().bold().to_string()
            } else {
                "".to_string()
            };
            AccountDisplay {
                num: idx + 1,
                active,
                name: acc.name.unwrap_or_default(),
                email: acc.email,
                tier: acc
                    .tier
                    .as_deref()
                    .map(color_tier)
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                tags: acc.tags.join(", "),
                uuid: acc.id,
            }
        })
        .collect();

    if display_list.is_empty() {
        println!("No AGY accounts registered. Use `agy-auth add` to log in.");
    } else {
        println!("{}", Table::new(display_list));
    }

    Ok(())
}

async fn add_account(refresh_token: Option<String>, stdin: bool) -> anyhow::Result<()> {
    // Interactive logins return the freshly exchanged TokenResponse, so the
    // code never hits the token endpoint a second time here.
    let refresh_token = if stdin {
        use std::io::Read as _;

        let mut buffer = String::new();
        std::io::stdin()
            .read_to_string(&mut buffer)
            .map_err(|e| anyhow::anyhow!("Failed to read refresh token from stdin: {}", e))?;
        let token = buffer.trim().to_string();
        if token.is_empty() {
            return Err(anyhow::anyhow!(
                "No refresh token received on stdin (input was empty)"
            ));
        }
        Some(token)
    } else {
        refresh_token
    };

    let token_res = match refresh_token.as_deref() {
        Some(rt) => {
            println!("Authenticating with Google OAuth...");
            oauth::refresh_access_token(rt)
                .await
                .map_err(|e| anyhow::anyhow!("Failed to exchange token: {}", e))?
        }
        None => run_interactive_login().await?,
    };

    let user_info = oauth::get_user_info(&token_res.access_token)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to retrieve user info: {}", e))?;

    // Prefer a server-rotated refresh token over the manually provided one.
    let final_refresh = token_res
        .refresh_token
        .clone()
        .filter(|value| !value.trim().is_empty())
        .or(refresh_token)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Google did not return a refresh token. If you've logged in before, please revoke access first or pass the refresh token manually."
            )
        })?;

    let token_data = TokenData::new(
        token_res.access_token,
        final_refresh,
        token_res.expires_in,
        Some(user_info.email.clone()),
    )
    .with_oauth_metadata(token_res.oauth_client_key, token_res.id_token);

    let email = user_info.email.clone();
    let display_name = user_info.get_display_name();

    // upsert_account already returns the saved account — no disk re-read needed.
    let mut account = storage::upsert_account(email.clone(), display_name, token_data)
        .map_err(|e| anyhow::anyhow!("Failed to register account: {}", e))?;

    println!("Successfully registered account: {}", email.bright_green());

    // Best-effort tier detection for the freshly added account.
    match refresh_account_tier(&mut account).await {
        Ok(()) => println!(
            "Detected tier: {}",
            color_tier(account.tier.as_deref().unwrap_or("-"))
        ),
        Err(e) => println!("{} Tier detection skipped: {}", "Note:".yellow(), e),
    }

    println!(
        "Use `agy-auth switch {}` to switch to this account.",
        email.cyan()
    );

    Ok(())
}

/// Refresh the account token if needed, query its subscription tier, and
/// persist both to the account file.
pub(crate) async fn refresh_account_tier(account: &mut Account) -> Result<(), String> {
    let (fresh_token, refreshed) = oauth::ensure_fresh_token(&account.token).await?;
    if refreshed {
        account.token = fresh_token;
        // Persist the rotated token BEFORE probing the tier: if fetch_tier
        // fails, the freshly refreshed credentials must not be lost.
        storage::save_account(account)?;
    }

    let tier_info = oauth::fetch_tier(&account.token.access_token).await?;
    account.tier = Some(tier_info.tier);
    account.tier_name = tier_info.name;
    account.tier_updated_at = Some(chrono::Utc::now().timestamp());

    storage::save_account(account)
}

fn tier_display(account: &Account) -> String {
    match (&account.tier, &account.tier_name) {
        (Some(t), Some(n)) => format!("{} ({})", color_tier(t), n),
        (Some(t), None) => color_tier(t).to_string(),
        _ => "-".to_string(),
    }
}

fn tag_command(
    all: bool,
    ids: &[usize],
    account: Option<&str>,
    tag: &str,
    remove: bool,
) -> anyhow::Result<()> {
    let accounts = storage::list_accounts().map_err(|e| anyhow::anyhow!(e))?;
    if accounts.is_empty() {
        return Err(anyhow::anyhow!(
            "No registered accounts found. Please add an account using `agy-auth add` first."
        ));
    }

    if remove && tag.trim().is_empty() {
        return Err(anyhow::anyhow!(
            "--remove needs a tag to remove; pass an empty tag WITHOUT --remove to clear all tags"
        ));
    }

    // Row numbers shown by `agy-auth list`: enumerate(list_accounts order) + 1.
    let rows: std::collections::BTreeSet<usize> = if all {
        (1..=accounts.len()).collect()
    } else if let Some(reference) = account {
        let target = resolve_account(&accounts, reference)?;
        let index = accounts
            .iter()
            .position(|acc| acc.id == target.id)
            .expect("resolved account comes from the same list");
        std::iter::once(index + 1).collect()
    } else {
        let mut rows = std::collections::BTreeSet::new();
        for num in ids {
            if *num == 0 || *num > accounts.len() {
                return Err(anyhow::anyhow!(
                    "Invalid account ID {}: valid range is 1-{} (see `agy-auth list`)",
                    num,
                    accounts.len()
                ));
            }
            rows.insert(*num);
        }
        rows
    };

    // An empty tag clears all tags of the target accounts (--remove is
    // rejected above for empty tags, so this can only mean plain add mode).
    let clearing = tag.trim().is_empty();

    let mut changed = 0usize;
    let mut unchanged = 0usize;
    for num in rows {
        let mut account = accounts[num - 1].clone();
        if remove {
            let tag = tag.trim();
            let before = account.tags.len();
            account.tags.retain(|t| !t.eq_ignore_ascii_case(tag));
            if account.tags.len() == before {
                println!("  = {} (not tagged)", account.email);
                unchanged += 1;
                continue;
            }
            storage::save_account(&account).map_err(|e| anyhow::anyhow!(e))?;
            println!("  - {} [{}]", account.email.bright_green(), tag);
            changed += 1;
        } else if clearing {
            if account.tags.is_empty() {
                println!("  = {} (no tags)", account.email);
                unchanged += 1;
                continue;
            }
            account.tags.clear();
            storage::save_account(&account).map_err(|e| anyhow::anyhow!(e))?;
            println!("  - {} (cleared)", account.email.bright_green());
            changed += 1;
        } else {
            let tag = tag.trim();
            if account.tags.iter().any(|t| t.eq_ignore_ascii_case(tag)) {
                println!("  = {} (already tagged)", account.email);
                unchanged += 1;
                continue;
            }
            account.tags.push(tag.to_string());
            storage::save_account(&account).map_err(|e| anyhow::anyhow!(e))?;
            println!("  + {} [{}]", account.email.bright_green(), tag);
            changed += 1;
        }
    }

    if remove {
        println!(
            "{} Removed tag '{}' from {} account(s) ({} did not have it).",
            "Success:".green().bold(),
            tag.trim(),
            changed,
            unchanged
        );
    } else if clearing {
        println!(
            "{} Cleared tags on {} account(s) ({} had none).",
            "Success:".green().bold(),
            changed,
            unchanged
        );
    } else {
        println!(
            "{} Tagged {} account(s) with '{}' ({} already had it).",
            "Success:".green().bold(),
            changed,
            tag.trim(),
            unchanged
        );
    }

    Ok(())
}

async fn tier_command(
    account_ref: Option<&str>,
    set: Option<&str>,
    clear: bool,
) -> anyhow::Result<()> {
    let accounts = storage::list_accounts().map_err(|e| anyhow::anyhow!(e))?;
    if accounts.is_empty() {
        return Err(anyhow::anyhow!(
            "No registered accounts found. Please add an account using `agy-auth add` first."
        ));
    }

    if let Some(value) = set {
        let account_ref = account_ref.expect("--set requires an account");
        let target = resolve_account(&accounts, account_ref)?;

        let mut account = target.clone();
        account.tier = Some(models::canonicalize_tier(value));
        account.tier_name = None;
        account.tier_updated_at = Some(chrono::Utc::now().timestamp());
        storage::save_account(&account).map_err(|e| anyhow::anyhow!(e))?;
        println!(
            "{} Set tier of {} to {}",
            "Success:".green().bold(),
            account.email.bright_green(),
            color_tier(account.tier.as_deref().unwrap_or("-"))
        );
        return Ok(());
    }

    if clear {
        let account_ref = account_ref.expect("--clear requires an account");
        let target = resolve_account(&accounts, account_ref)?;

        let mut account = target.clone();
        account.tier = None;
        account.tier_name = None;
        account.tier_updated_at = None;
        storage::save_account(&account).map_err(|e| anyhow::anyhow!(e))?;
        println!(
            "{} Cleared tier of {}",
            "Success:".green().bold(),
            account.email.bright_green()
        );
        return Ok(());
    }

    // Auto-detect: single account or all of them.
    let targets: Vec<Account> = match account_ref {
        Some(r) => {
            let target = resolve_account(&accounts, r)?;
            vec![target.clone()]
        }
        None => accounts,
    };

    let total = targets.len();
    println!("Detecting subscription tier for {} account(s)...", total);
    let results: Vec<TierProbeResult> = if total == 1 {
        // Single account: probe inline, no concurrency machinery.
        let account = targets.into_iter().next().expect("one target");
        vec![probe_tier_once(0, account).await]
    } else {
        detect_tiers_concurrently(targets).await
    };

    let mut updated = 0usize;
    let mut failed = 0usize;
    // Results are collected back into the original account order.
    for result in results {
        match result.outcome {
            Ok(()) => {
                let (tier, tier_name) =
                    result.tier.clone().unwrap_or_else(|| (String::new(), None));
                let name_suffix = tier_name.map(|n| format!(" ({})", n)).unwrap_or_default();
                println!(
                    "  {} -> {}{}",
                    result.email.bright_green(),
                    color_tier(&tier),
                    name_suffix.dimmed()
                );
                updated += 1;
            }
            Err(e) => {
                println!(
                    "  {} -> {}",
                    result.email.yellow(),
                    format!("failed: {}", e).red()
                );
                failed += 1;
            }
        }
    }

    if total > 1 {
        println!(
            "{} {} updated, {} failed.",
            "Done:".green().bold(),
            updated,
            failed
        );
    }

    Ok(())
}

/// One finished tier probe, carrying the caller's original position so results
/// can be reported in the same order as `agy-auth list`.
struct TierProbeResult {
    index: usize,
    email: String,
    /// (tier id, display name) when the probe succeeded.
    tier: Option<(String, Option<String>)>,
    outcome: Result<(), String>,
}

async fn probe_tier_once(index: usize, mut account: Account) -> TierProbeResult {
    let email = account.email.clone();
    match refresh_account_tier(&mut account).await {
        Ok(()) => TierProbeResult {
            index,
            email,
            tier: Some((
                account.tier.clone().unwrap_or_default(),
                account.tier_name.clone(),
            )),
            outcome: Ok(()),
        },
        Err(e) => TierProbeResult {
            index,
            email,
            tier: None,
            outcome: Err(e),
        },
    }
}

/// Probe every account's subscription tier with at most 5 concurrent network
/// probes. Each task only touches its own `accounts/<id>.json`, so there is no
/// shared index write; results keep the caller's original ordering.
async fn detect_tiers_concurrently(targets: Vec<Account>) -> Vec<TierProbeResult> {
    let semaphore = Arc::new(Semaphore::new(5));
    let mut join_set = JoinSet::new();

    for (index, account) in targets.into_iter().enumerate() {
        let semaphore = semaphore.clone();
        join_set.spawn(async move {
            let Ok(_permit) = semaphore.acquire().await else {
                return TierProbeResult {
                    index,
                    email: account.email.clone(),
                    tier: None,
                    outcome: Err("internal error: concurrency limit broken".to_string()),
                };
            };
            probe_tier_once(index, account).await
        });
    }

    let mut results = Vec::new();
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(result) => results.push(result),
            Err(e) => results.push(TierProbeResult {
                // The probe task itself panicked; record an honest failure so
                // the summary stays complete. usize::MAX sorts it last.
                index: usize::MAX,
                email: "<internal error>".to_string(),
                tier: None,
                outcome: Err(format!("internal error: {}", e)),
            }),
        }
    }
    results.sort_by_key(|result| result.index);
    results
}

async fn run_interactive_login() -> anyhow::Result<oauth::TokenResponse> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| anyhow::anyhow!("Failed to bind to local port: {}", e))?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://localhost:{}/oauth-callback", port);
    let expected_state = uuid::Uuid::new_v4().to_string();
    let pkce = oauth::generate_pkce();

    let auth_url = oauth::get_auth_url(&redirect_uri, Some(&expected_state), Some(&pkce.challenge));

    println!(
        "{}\n",
        "Please open the following link in your browser to authorize AGY CLI:"
            .bright_blue()
            .bold()
    );
    println!("  {}", auth_url.underline().cyan());
    println!("\nWaiting for browser callback on port {}...", port);

    open_browser(&auth_url);

    let timeout_dur = tokio::time::Duration::from_secs(300);

    tokio::select! {
        res = accept_and_extract_code(listener, &expected_state) => {
            let auth_code = res?;
            println!("Authorization code received! Exchanging code...");
            let token_res = oauth::exchange_code(&auth_code, &redirect_uri, Some(&pkce.verifier))
                .await
                .map_err(|e| anyhow::anyhow!("Failed to exchange authorization code: {}", e))?;
            // Validate the refresh token here so the caller gets a complete,
            // ready-to-persist TokenResponse.
            if token_res
                .refresh_token
                .as_deref()
                .map(str::trim)
                .unwrap_or_default()
                .is_empty()
            {
                return Err(anyhow::anyhow!(
                    "Google did not return a refresh token. If you've logged in before, please revoke access first or pass the refresh token manually."
                ));
            }
            Ok(token_res)
        }
        _ = tokio::time::sleep(timeout_dur) => {
            Err(anyhow::anyhow!("Interactive login timed out after 5 minutes"))
        }
    }
}

/// What the callback server should do after handling one connection.
enum CallbackOutcome {
    /// A valid authorization code arrived; stop waiting.
    Authorized(String),
    /// Google reported an OAuth error (e.g. access_denied); stop waiting and
    /// surface a clear failure to the terminal instead of dead-waiting.
    Fatal(String),
    /// Nothing usable (browser preconnect, foreign path, stale tab, malformed
    /// request); keep waiting for the real callback.
    Ignore,
}

async fn accept_and_extract_code(
    listener: tokio::net::TcpListener,
    expected_state: &str,
) -> anyhow::Result<String> {
    // Bounded so a flood of junk connections cannot queue unbounded outcomes;
    // 32 is far above any realistic browser preconnect burst.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<CallbackOutcome>(32);

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let expected_state = expected_state.to_string();
                let tx = tx.clone();
                // The handler runs fully detached: control returns to `select!`
                // immediately, so an idle preconnect socket holding its whole
                // read budget can never delay accepting the real callback.
                tokio::spawn(async move {
                    let outcome = handle_callback_connection(stream, &expected_state).await;
                    let _ = tx.send(outcome).await;
                });
            }
            outcome = rx.recv() => {
                match outcome {
                    Some(CallbackOutcome::Authorized(code)) => return Ok(code),
                    Some(CallbackOutcome::Fatal(message)) => {
                        return Err(anyhow::anyhow!(message));
                    }
                    // Ignore, or every handler is gone (impossible while `tx`
                    // outlives the loop): keep waiting for the real callback.
                    Some(CallbackOutcome::Ignore) | None => continue,
                }
            }
        }
    }
}

/// Upper bound for one HTTP request head; a callback URL never gets close.
const MAX_REQUEST_BYTES: usize = 16 * 1024;
/// Per-connection budget for reading the request head.
const CONNECTION_READ_TIMEOUT: tokio::time::Duration = tokio::time::Duration::from_secs(5);

/// Read one HTTP request head: loop until the `\r\n\r\n` terminator, the
/// 16 KB cap, a 5 s timeout, or EOF. `None` means the connection produced
/// nothing usable (a browser preconnect opens and closes without sending data).
async fn read_request_head(stream: &mut tokio::net::TcpStream) -> Option<String> {
    let read_head = async {
        let mut buffer: Vec<u8> = Vec::with_capacity(1024);
        let mut chunk = [0u8; 1024];
        loop {
            let bytes_read = stream.read(&mut chunk).await.ok()?;
            if bytes_read == 0 {
                // EOF before any usable request: preconnect or aborted client.
                return None;
            }
            buffer.extend_from_slice(&chunk[..bytes_read]);
            if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                return Some(buffer);
            }
            if buffer.len() > MAX_REQUEST_BYTES {
                return None;
            }
        }
    };

    match tokio::time::timeout(CONNECTION_READ_TIMEOUT, read_head).await {
        Ok(inner) => inner.map(|buffer| String::from_utf8_lossy(&buffer).into_owned()),
        Err(_) => None,
    }
}

/// The parsed query of an `/oauth-callback` request.
#[derive(Debug, PartialEq, Eq)]
enum CallbackQuery {
    /// `?code=...&state=...` — a complete authorization callback.
    Code { code: String, state: String },
    /// `?error=...&error_description=...` — the OAuth server or user refused.
    OAuthError {
        error: String,
        description: Option<String>,
        /// Echoed state, if any: only a matching (or absent) state proves the
        /// error belongs to the current login instead of a stale tab.
        state: Option<String>,
    },
    /// Missing both a code and an error (or a required value was empty).
    Malformed,
}

/// Parse the raw query string of an OAuth callback request. Percent-encoding
/// and `+`-as-space are decoded exactly like a form submission.
fn parse_callback_query(query: &str) -> CallbackQuery {
    let mut code = None;
    let mut state = None;
    let mut error = None;
    let mut error_description = None;

    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "code" => code = Some(value.into_owned()),
            "state" => state = Some(value.into_owned()),
            "error" => error = Some(value.into_owned()),
            "error_description" => error_description = Some(value.into_owned()),
            _ => {}
        }
    }

    if let Some(error) = error.filter(|value| !value.trim().is_empty()) {
        let description = error_description
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        return CallbackQuery::OAuthError {
            error,
            description,
            state,
        };
    }

    match (code, state) {
        (Some(code), Some(state)) if !code.trim().is_empty() && !state.trim().is_empty() => {
            CallbackQuery::Code { code, state }
        }
        _ => CallbackQuery::Malformed,
    }
}

/// What the server should answer for one parsed callback query.
#[derive(Debug, PartialEq, Eq)]
enum CallbackDecision {
    /// Store the code and show the success page.
    DeliverCode(String),
    /// Show the error page and stop waiting for further callbacks.
    ReportOAuthError {
        error: String,
        description: Option<String>,
    },
    /// State mismatch (typically a stale tab): 400 page, keep waiting.
    RejectStateMismatch,
    /// Incomplete callback: 400 page, keep waiting.
    RejectMalformed,
}

fn decide_callback_response(query: &str, expected_state: &str) -> CallbackDecision {
    match parse_callback_query(query) {
        CallbackQuery::Code { code, state } if state == expected_state => {
            CallbackDecision::DeliverCode(code)
        }
        CallbackQuery::Code { .. } => CallbackDecision::RejectStateMismatch,
        CallbackQuery::OAuthError {
            error,
            description,
            state,
        } => {
            // A stale tab can deliver an error callback too: only trust an
            // error whose state matches the current flow (or carries no state
            // at all); anything else gets a 400 page and the wait continues.
            if state.as_deref() == Some(expected_state) || state.is_none() {
                CallbackDecision::ReportOAuthError { error, description }
            } else {
                CallbackDecision::RejectStateMismatch
            }
        }
        CallbackQuery::Malformed => CallbackDecision::RejectMalformed,
    }
}

/// Escape a dynamic fragment for safe interpolation into the callback HTML
/// pages (both attribute and text context).
fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Serialize one HTTP/1.1 response with an accurate Content-Length header.
fn http_response(status: &str, content_type: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {}\r\nContent-Type: {}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        content_type,
        body.len(),
        body
    )
}

/// Best-effort response write: a client that hung up mid-request must never
/// take the login flow down.
async fn write_response(stream: &mut tokio::net::TcpStream, response: &str) {
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
}

/// The dark-theme page shown in the browser after the OAuth round trip. All
/// dynamic fragments are escaped; the hint text is intentionally bilingual so
/// the tone matches the rest of the login flow.
fn build_callback_page(ok: bool, title: &str, message: &str, detail: Option<&str>) -> String {
    let accent = if ok { "#4ade80" } else { "#f87171" };
    let icon = if ok { "\u{2705}" } else { "\u{26a0}\u{fe0f}" };
    let title_html = html_escape(title);
    let message_html = html_escape(message);
    let detail_html = detail
        .map(|text| format!("<p style=\"color: #f87171;\">{}</p>", html_escape(text)))
        .unwrap_or_default();
    let close_script = if ok {
        "<script>setTimeout(function() { window.close(); }, 2000);</script>"
    } else {
        ""
    };

    format!(
        "<html>\
         <head><meta charset=\"utf-8\"><title>{title_html}</title></head>\
         <body style=\"font-family: sans-serif; text-align: center; padding: 50px; background: #0d1117; color: #fff;\">\
         <h1 style=\"color: {accent};\">{icon} {title_html}</h1>\
         <p>{message_html}</p>\
         {detail_html}\
         <p style=\"color: #8b949e; margin-top: 24px;\">您可以安全地关闭此标签页并返回终端。<br>You can safely close this tab and return to the terminal.</p>\
         {close_script}\
         </body>\
         </html>"
    )
}

async fn handle_callback_connection(
    mut stream: tokio::net::TcpStream,
    expected_state: &str,
) -> CallbackOutcome {
    let Some(request) = read_request_head(&mut stream).await else {
        return CallbackOutcome::Ignore;
    };

    let first_line = request.lines().next().unwrap_or_default();
    let mut parts = first_line.split_whitespace();
    let (method, target) = (parts.next(), parts.next());
    let Some(target) = target.filter(|_| method == Some("GET")) else {
        write_response(
            &mut stream,
            &http_response("404 Not Found", "text/plain", "Not Found"),
        )
        .await;
        return CallbackOutcome::Ignore;
    };

    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != "/oauth-callback" {
        write_response(
            &mut stream,
            &http_response("404 Not Found", "text/plain", "Not Found"),
        )
        .await;
        return CallbackOutcome::Ignore;
    }

    match decide_callback_response(query, expected_state) {
        CallbackDecision::DeliverCode(code) => {
            write_response(
                &mut stream,
                &http_response(
                    "200 OK",
                    "text/html",
                    &build_callback_page(
                        true,
                        "授权成功 / Sign-in Successful",
                        "您已成功登录，可以返回终端继续。/ You are signed in and can return to the terminal.",
                        None,
                    ),
                ),
            )
            .await;
            CallbackOutcome::Authorized(code)
        }
        CallbackDecision::ReportOAuthError { error, description } => {
            let mut detail = format!("Error: {}", error);
            if let Some(description) = description.as_deref() {
                detail.push_str(&format!(" — {}", description));
            }
            write_response(
                &mut stream,
                &http_response(
                    "200 OK",
                    "text/html",
                    &build_callback_page(
                        false,
                        "登录失败 / Sign-in Failed",
                        "授权未完成，请返回终端查看错误详情后重试。/ Authorization did not complete; check the terminal for details and try again.",
                        Some(&detail),
                    ),
                ),
            )
            .await;
            let mut terminal_message = format!("OAuth sign-in failed: {}", error);
            if let Some(description) = description {
                terminal_message.push_str(&format!(" ({})", description));
            }
            CallbackOutcome::Fatal(terminal_message)
        }
        CallbackDecision::RejectStateMismatch => {
            write_response(
                &mut stream,
                &http_response(
                    "400 Bad Request",
                    "text/html",
                    &build_callback_page(
                        false,
                        "请求无效 / Invalid Request",
                        "回调校验失败（state 不匹配），可能来自旧标签页；终端仍在等待有效回调。/ This callback failed validation (state mismatch), likely from a stale tab. The terminal is still waiting for a valid callback.",
                        None,
                    ),
                ),
            )
            .await;
            CallbackOutcome::Ignore
        }
        CallbackDecision::RejectMalformed => {
            write_response(
                &mut stream,
                &http_response(
                    "400 Bad Request",
                    "text/html",
                    &build_callback_page(
                        false,
                        "请求无效 / Invalid Request",
                        "回调缺少必要的参数（code / state）。/ The callback is missing required parameters (code / state).",
                        None,
                    ),
                ),
            )
            .await;
            CallbackOutcome::Ignore
        }
    }
}

fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    // rundll32 is invoked directly (no cmd.exe), so URLs containing `&` and
    // other shell metacharacters cannot be truncated or inject commands.
    #[cfg(target_os = "windows")]
    let _ = Command::new("rundll32")
        .args(["url.dll,FileProtocolHandler", url])
        .spawn();
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(url).spawn();
}

async fn switch_account(account_ref: Option<&str>) -> anyhow::Result<()> {
    let accounts = storage::list_accounts().map_err(|e| anyhow::anyhow!(e))?;
    if accounts.is_empty() {
        return Err(anyhow::anyhow!(
            "No registered accounts found. Please add an account using `agy-auth add` first."
        ));
    }

    let target = match account_ref {
        Some(r) => resolve_account(&accounts, r)?.clone(),
        None => {
            use dialoguer::{theme::ColorfulTheme, Select};

            let current_id = storage::get_current_account_id();
            let mut items = Vec::new();
            let mut default_idx = 0;

            for (idx, acc) in accounts.iter().enumerate() {
                let mut label = acc.email.clone();
                if let Some(ref name) = acc.name {
                    if !name.is_empty() {
                        label = format!("{} ({})", label, name);
                    }
                }
                if Some(acc.id.clone()) == current_id {
                    label = format!("{} {}", label, "[Active]".green().bold());
                    default_idx = idx;
                }
                if let Some(tier) = &acc.tier {
                    label = format!("{} [{}]", label, color_tier(tier));
                }
                if !acc.tags.is_empty() {
                    label = format!("{} [{}]", label, acc.tags.join(", "));
                }
                items.push(label);
            }

            let selection = Select::with_theme(&ColorfulTheme::default())
                .with_prompt("Select the account to switch to")
                .default(default_idx)
                .items(&items)
                .interact_opt()
                .map_err(|e| anyhow::anyhow!("Failed to read selection: {}", e))?;

            match selection {
                Some(idx) => accounts.into_iter().nth(idx).unwrap(),
                None => {
                    println!("Switch cancelled.");
                    return Ok(());
                }
            }
        }
    };

    switch_to_account_object(&target).await
}

async fn switch_to_account_object(target: &Account) -> anyhow::Result<()> {
    let mut account = target.clone();

    // Ensure token is fresh
    let (fresh_token, refreshed) = oauth::ensure_fresh_token(&account.token)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to refresh access token: {}", e))?;
    if refreshed {
        account.token = fresh_token;
    }

    // Persist refreshed credentials before changing the client's active identity.
    account.update_last_used();
    storage::save_account(&account).map_err(|e| anyhow::anyhow!(e))?;

    // Inject system credentials (Keychain / Credential Manager / Secret Service)
    credential::write_antigravity_system_credential(&account)
        .map_err(|e| anyhow::anyhow!("Failed to write system credentials: {}", e))?;

    google_accounts::sync_active_account(&account.email).map_err(|e| {
        anyhow::anyhow!(
            "System credentials were updated, but google_accounts.json synchronization failed: {:#}. Retry switching the account.",
            e
        )
    })?;

    // Only mark the account active after both client credential stores are synced.
    storage::set_current_account_id(&account.id).map_err(|e| {
        anyhow::anyhow!(
            "Client credentials and google_accounts.json were updated, but the local active account could not be saved: {}. Retry switching the account.",
            e
        )
    })?;

    // Optionally inject into the Antigravity IDE SQLite profile if it exists.
    // A failure here (e.g. the IDE is locking its database) must not roll back
    // the already-completed credential switch.
    if let Some(db_path) = ide_db::get_default_ide_db_path() {
        if let Err(e) = ide_db::inject_account_to_ide_db(&db_path, &account) {
            println!(
                "{} IDE profile not updated: {} (close the running IDE and switch again to retry).",
                "Warning:".yellow().bold(),
                e
            );
        }
    }

    println!(
        "{} Switched to AGY account: {}",
        "Success:".green().bold(),
        account.email.bright_green()
    );
    println!("Note: Restart any running agy session for the new credentials to take effect.");

    Ok(())
}

async fn show_current_account(json: bool) -> anyhow::Result<()> {
    let current_id = storage::get_current_account_id();
    if json {
        // `null` (with exit code 0) when no account is active.
        let view = current_id
            .map(|id| -> anyhow::Result<Option<AccountJsonView>> {
                let account = storage::load_account(&id).map_err(|e| anyhow::anyhow!(e))?;
                Ok(Some(AccountJsonView::from_account(&account, true, None)))
            })
            .transpose()?
            .flatten();
        println!("{}", serde_json::to_string_pretty(&view)?);
        return Ok(());
    }
    if let Some(id) = current_id {
        let account = storage::load_account(&id).map_err(|e| anyhow::anyhow!(e))?;
        println!("Currently active AGY account:");
        println!("  {:<10} {}", "Email:".bright_blue(), account.email);
        println!("  {:<10} {}", "ID:".bright_blue(), account.id);
        println!(
            "  {:<10} {}",
            "Name:".bright_blue(),
            account.name.as_deref().unwrap_or_default()
        );
        println!("  {:<10} {}", "Tier:".bright_blue(), tier_display(&account));
        println!(
            "  {:<10} {}",
            "Tags:".bright_blue(),
            account.tags.join(", ")
        );
        println!(
            "  {:<10} {}",
            "Created:".bright_blue(),
            chrono::DateTime::from_timestamp(account.created_at, 0)
                .unwrap_or_default()
                .to_rfc3339()
        );
        println!(
            "  {:<10} {}",
            "Last Used:".bright_blue(),
            chrono::DateTime::from_timestamp(account.last_used, 0)
                .unwrap_or_default()
                .to_rfc3339()
        );
    } else {
        println!("No active AGY account selected. Use `agy-auth switch <account_id_or_email>` or `agy-auth add`.");
    }
    Ok(())
}

async fn delete_account(account_ref: &str, yes: bool) -> anyhow::Result<()> {
    let accounts = storage::list_accounts().map_err(|e| anyhow::anyhow!(e))?;
    let target = resolve_account(&accounts, account_ref)?;

    if !yes {
        use std::io::IsTerminal;

        if std::io::stdin().is_terminal() {
            use dialoguer::{theme::ColorfulTheme, Confirm};

            let confirmed = Confirm::with_theme(&ColorfulTheme::default())
                .with_prompt(format!("Delete account {}?", target.email))
                .default(false)
                .interact()
                .map_err(|e| anyhow::anyhow!("Failed to read confirmation: {}", e))?;
            if !confirmed {
                println!("Delete cancelled.");
                return Ok(());
            }
        } else {
            return Err(anyhow::anyhow!(
                "Refusing to delete '{}' without confirmation in non-interactive mode; pass --yes to confirm.",
                target.email
            ));
        }
    }

    // Read before deleting: storage::delete_account already clears the active
    // selection when it points at the deleted account, so checking afterwards
    // would never observe it (the old dead-code bug).
    let was_active = storage::get_current_account_id().as_deref() == Some(target.id.as_str());

    storage::delete_account(&target.id).map_err(|e| anyhow::anyhow!(e))?;
    println!(
        "{} Deleted account: {}",
        "Success:".green().bold(),
        target.email.bright_green()
    );

    if was_active {
        println!("The active account was deleted. No active account is currently selected.");
        println!(
            "Note: the system keyring may still hold the old credentials; run `agy-auth switch` to pick another account."
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escape_neutralizes_markup_and_quotes() {
        assert_eq!(
            html_escape("<script>alert('x')</script>"),
            "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;"
        );
        assert_eq!(html_escape("a&b\"c"), "a&amp;b&quot;c");
        assert_eq!(html_escape("plain text"), "plain text");
        // Escaping is idempotent enough for attribute + text context: the raw
        // payload must never survive as markup.
        let payload = "<img src=x onerror=alert(1)>";
        assert!(!build_callback_page(false, "t", "m", Some(payload)).contains(payload));
    }

    #[test]
    fn callback_query_parses_code_and_state() {
        assert_eq!(
            parse_callback_query("code=abc&state=xyz"),
            CallbackQuery::Code {
                code: "abc".to_string(),
                state: "xyz".to_string()
            }
        );
    }

    #[test]
    fn callback_query_decodes_percent_and_plus() {
        assert_eq!(
            parse_callback_query("error=access_denied&error_description=User+denied%20access"),
            CallbackQuery::OAuthError {
                error: "access_denied".to_string(),
                description: Some("User denied access".to_string()),
                state: None,
            }
        );
    }

    #[test]
    fn callback_query_without_error_description_still_reports_error() {
        assert_eq!(
            parse_callback_query("error=server_error"),
            CallbackQuery::OAuthError {
                error: "server_error".to_string(),
                description: None,
                state: None,
            }
        );
    }

    #[test]
    fn callback_query_captures_state_on_error_callbacks() {
        assert_eq!(
            parse_callback_query("error=access_denied&state=old-tab"),
            CallbackQuery::OAuthError {
                error: "access_denied".to_string(),
                description: None,
                state: Some("old-tab".to_string()),
            }
        );
    }

    #[test]
    fn callback_query_missing_params_is_malformed() {
        assert_eq!(parse_callback_query(""), CallbackQuery::Malformed);
        assert_eq!(parse_callback_query("foo=bar"), CallbackQuery::Malformed);
        // A callback without state cannot be validated.
        assert_eq!(parse_callback_query("code=abc"), CallbackQuery::Malformed);
        assert_eq!(parse_callback_query("state=xyz"), CallbackQuery::Malformed);
    }

    #[test]
    fn callback_decision_state_mismatch_keeps_waiting() {
        assert_eq!(
            decide_callback_response("code=abc&state=stale", "fresh"),
            CallbackDecision::RejectStateMismatch
        );
        assert_eq!(
            decide_callback_response("code=abc&state=fresh", "fresh"),
            CallbackDecision::DeliverCode("abc".to_string())
        );
    }

    #[test]
    fn oauth_error_from_a_stale_tab_does_not_abort_the_login() {
        // A stale tab's refusal carries the OLD state: 400 page, keep waiting.
        assert_eq!(
            decide_callback_response("error=access_denied&state=old-tab", "fresh"),
            CallbackDecision::RejectStateMismatch
        );
        // A refusal that belongs to the current flow still ends the wait...
        assert_eq!(
            decide_callback_response("error=access_denied&state=fresh", "fresh"),
            CallbackDecision::ReportOAuthError {
                error: "access_denied".to_string(),
                description: None,
            }
        );
        // ...as does one that carries no state at all.
        assert_eq!(
            decide_callback_response("error=server_error", "fresh"),
            CallbackDecision::ReportOAuthError {
                error: "server_error".to_string(),
                description: None,
            }
        );
    }

    #[test]
    fn http_response_has_accurate_content_length() {
        // The body contains multibyte UTF-8: length is bytes, not characters.
        let body = "<html>授权成功 héllo</html>";
        let response = http_response("200 OK", "text/html", body);
        let expected = body.len();
        assert!(
            response.contains(&format!("Content-Length: {expected}\r\n")),
            "{response}"
        );
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(response.ends_with(body));
    }

    #[test]
    fn callback_pages_escape_user_controlled_fragments() {
        let evil = "<script>alert('oauth')</script>";
        let error_page = build_callback_page(
            false,
            "登录失败 / Sign-in Failed",
            "message",
            Some(&format!("Error: {}", evil)),
        );
        assert!(!error_page.contains(evil), "{error_page}");
        assert!(error_page.contains(&html_escape(evil)));

        let success_page = build_callback_page(true, "授权成功 / Sign-in Successful", evil, None);
        assert!(!success_page.contains(evil));
        // Success page auto-closes; error pages never do.
        assert!(success_page.contains("window.close()"));
        assert!(!error_page.contains("window.close()"));
    }

    /// Drive `accept_and_extract_code` against a real loopback listener.
    async fn spawn_callback_server() -> (
        std::net::SocketAddr,
        tokio::task::JoinHandle<anyhow::Result<String>>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        (
            addr,
            tokio::spawn(accept_and_extract_code(listener, "state-1")),
        )
    }

    #[tokio::test]
    async fn empty_preconnect_does_not_block_the_real_callback() {
        let (addr, waiter) = spawn_callback_server().await;

        // Browser preconnect: open and close without sending a single byte.
        drop(tokio::net::TcpStream::connect(addr).await.unwrap());

        // The real callback arrives on a separate connection and must win.
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET /oauth-callback?code=abc&state=state-1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await
            .unwrap();

        let code = tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("callback server must not be blocked by the empty connection")
            .unwrap()
            .unwrap();
        assert_eq!(code, "abc");
    }

    #[tokio::test]
    async fn idle_preconnect_held_open_does_not_delay_the_real_callback() {
        let (addr, waiter) = spawn_callback_server().await;

        // Browser preconnect kept OPEN (no FIN, no data): it holds its whole
        // 5 s read budget, so the accept loop must never wait on it.
        let _idle = tokio::net::TcpStream::connect(addr).await.unwrap();

        // The real callback must win well inside one connection read timeout.
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET /oauth-callback?code=abc&state=state-1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await
            .unwrap();

        let code = tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
            .await
            .expect("an idle preconnect must not delay the real callback")
            .unwrap()
            .unwrap();
        assert_eq!(code, "abc");
    }

    #[tokio::test]
    async fn state_mismatch_answers_400_and_keeps_waiting() {
        let (addr, waiter) = spawn_callback_server().await;

        // A stale tab with the wrong state gets a 400 HTML page...
        let mut stale = tokio::net::TcpStream::connect(addr).await.unwrap();
        stale
            .write_all(
                b"GET /oauth-callback?code=old&state=stale HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        stale.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response).into_owned();
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{response}"
        );
        assert!(response.contains("Content-Length:"), "{response}");

        // ...and the server must still be waiting for the valid callback.
        let mut fresh = tokio::net::TcpStream::connect(addr).await.unwrap();
        fresh
            .write_all(
                b"GET /oauth-callback?code=new&state=state-1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await
            .unwrap();
        let code = tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("state mismatch must not end the wait")
            .unwrap()
            .unwrap();
        assert_eq!(code, "new");
    }

    #[tokio::test]
    async fn oauth_error_ends_the_wait_with_a_clear_failure() {
        let (addr, waiter) = spawn_callback_server().await;

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET /oauth-callback?error=access_denied&error_description=User%20denied%20access HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await
            .unwrap();

        let error = tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("an OAuth error must end the wait instead of dead-waiting")
            .unwrap()
            .expect_err("access_denied must surface as a failure");
        let message = format!("{error:#}");
        assert!(message.contains("access_denied"), "{message}");
        assert!(message.contains("User denied access"), "{message}");
    }

    fn test_account(id: &str, email: &str) -> Account {
        Account::new(
            id.to_string(),
            email.to_string(),
            TokenData::new(
                "access-secret".to_string(),
                "refresh-secret".to_string(),
                3600,
                Some(email.to_string()),
            ),
        )
    }

    fn test_accounts() -> Vec<Account> {
        vec![
            test_account("uuid-a", "alice@example.com"),
            test_account("uuid-b", "bob@example.com"),
        ]
    }

    #[test]
    fn resolve_account_matches_uuid_and_email() {
        let accounts = test_accounts();
        assert_eq!(
            resolve_account(&accounts, "uuid-b").unwrap().email,
            "bob@example.com"
        );
        // Email matching is case-insensitive (and tolerates padding).
        assert_eq!(
            resolve_account(&accounts, "  ALICE@EXAMPLE.COM ")
                .unwrap()
                .id,
            "uuid-a"
        );
    }

    #[test]
    fn resolve_account_matches_one_based_row_number() {
        let accounts = test_accounts();
        assert_eq!(resolve_account(&accounts, "1").unwrap().id, "uuid-a");
        assert_eq!(resolve_account(&accounts, "2").unwrap().id, "uuid-b");
    }

    #[test]
    fn resolve_account_rejects_zero_and_out_of_range_rows() {
        let accounts = test_accounts();
        for bad in ["0", "3"] {
            let err = resolve_account(&accounts, bad).unwrap_err();
            let message = format!("{err:#}");
            assert!(
                message.contains(&format!("Invalid account ID {}", bad)),
                "{message}"
            );
            assert!(message.contains("valid range is 1-2"), "{message}");
        }
    }

    #[test]
    fn resolve_account_on_empty_registry_gives_actionable_message() {
        // A numeric reference against an empty list must not leak the
        // nonsensical "valid range is 1-0" hint.
        let err = resolve_account(&[], "1").unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains("No registered accounts found"),
            "{message}"
        );
        assert!(message.contains("`agy-auth add`"), "{message}");
        assert!(!message.contains("1-0"), "{message}");
    }

    #[test]
    fn resolve_account_rejects_empty_and_unknown_references() {
        let accounts = test_accounts();
        assert!(resolve_account(&accounts, "   ").is_err());
        let err = resolve_account(&accounts, "nobody@example.com").unwrap_err();
        assert!(
            format!("{err:#}").contains("Account not found matching: 'nobody@example.com'"),
            "{err:#}"
        );
    }

    #[test]
    fn normalize_input_path_strips_quotes_and_expands_home() {
        let home = std::path::Path::new("/home/tester");
        assert_eq!(
            normalize_input_path("  '/tmp/a.json' ", Some(home)),
            PathBuf::from("/tmp/a.json")
        );
        assert_eq!(
            normalize_input_path("\"~/exports/a.json\"", Some(home)),
            PathBuf::from("/home/tester/exports/a.json")
        );
        assert_eq!(
            normalize_input_path("~", Some(home)),
            PathBuf::from("/home/tester")
        );
        assert_eq!(
            normalize_input_path("/tmp/plain.json", Some(home)),
            PathBuf::from("/tmp/plain.json")
        );
        // Without a home directory, `~` stays literal.
        assert_eq!(
            normalize_input_path("~/x.json", None),
            PathBuf::from("~/x.json")
        );
    }

    #[test]
    fn account_json_view_never_serializes_credentials() {
        let account = test_account("uuid-a", "alice@example.com");
        let view = AccountJsonView::from_account(&account, true, Some(1));
        let json = serde_json::to_string(&view).unwrap();
        assert!(
            !json.contains("token"),
            "JSON view must not contain any token field: {json}"
        );
        assert!(
            !json.contains("secret"),
            "JSON view must not contain credential values: {json}"
        );
        for field in ["\"id\"", "\"active\"", "\"email\"", "\"tier\"", "\"tags\""] {
            assert!(json.contains(field), "{field} missing from: {json}");
        }
    }
}
