use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use std::time::Duration;

fn decrypt(bytes: &[u8]) -> String {
    let decrypted: Vec<u8> = bytes.iter().map(|&b| b ^ 0x55).collect();
    String::from_utf8(decrypted).unwrap()
}

fn get_client_id() -> String {
    match std::env::var("GOOGLE_CLIENT_ID") {
        // Only override the built-in client when the variable carries a real
        // value; blank/whitespace exports must not produce broken auth URLs.
        Ok(value) if !value.trim().is_empty() => value,
        _ => {
            let bytes = [
                100, 101, 98, 100, 101, 101, 99, 101, 99, 101, 96, 108, 100, 120, 33, 56, 61, 38,
                38, 60, 59, 103, 61, 103, 100, 57, 54, 39, 48, 103, 102, 96, 35, 33, 58, 57, 58,
                63, 61, 97, 50, 97, 101, 102, 48, 37, 123, 52, 37, 37, 38, 123, 50, 58, 58, 50, 57,
                48, 32, 38, 48, 39, 54, 58, 59, 33, 48, 59, 33, 123, 54, 58, 56,
            ];
            decrypt(&bytes)
        }
    }
}

fn get_client_secret() -> String {
    match std::env::var("GOOGLE_CLIENT_SECRET") {
        Ok(value) if !value.trim().is_empty() => value,
        _ => {
            let bytes = [
                18, 26, 22, 6, 5, 13, 120, 30, 96, 109, 19, 2, 7, 97, 109, 99, 25, 49, 25, 31, 100,
                56, 25, 23, 109, 38, 13, 22, 97, 47, 99, 36, 17, 20, 51,
            ];
            decrypt(&bytes)
        }
    }
}

const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v2/userinfo";
const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const DEFAULT_OAUTH_CLIENT_KEY: &str = "antigravity_enterprise";
const LOAD_CODE_ASSIST_URL: &str = "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Shared HTTP client for every OAuth / UserInfo / Tier request: one
/// connection pool plus hard timeouts so a stalled network can never hang a
/// command indefinitely.
fn http_client() -> &'static reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .expect("Failed to build the shared OAuth HTTP client")
    })
}

/// PKCE pair per RFC 7636 with the S256 challenge method: the verifier is 43
/// base64url characters derived from OS CSPRNG bytes, the challenge is
/// BASE64URL(SHA256(verifier)).
#[derive(Debug, Clone)]
pub struct PkcePair {
    pub verifier: String,
    pub challenge: String,
}

pub fn generate_pkce() -> PkcePair {
    // Two v4 UUIDs yield 32 bytes from the OS CSPRNG; base64url-no-pad encodes
    // that to exactly 43 verifier characters (the RFC 7636 minimum length).
    let mut bytes = [0u8; 32];
    {
        let (first, second) = bytes.split_at_mut(16);
        first.copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        second.copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    }
    let verifier = URL_SAFE_NO_PAD.encode(bytes);
    let challenge = URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()));
    PkcePair {
        verifier,
        challenge,
    }
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Minimal FIPS 180-4 SHA-256. Zero third-party dependencies: the project's
/// cross-compile red line forbids new crates and any C / OpenSSL linkage.
// `chunks_exact` is deliberate for pre-1.88 toolchain compatibility; clippy
// only suggests `as_chunks` because the local toolchain is newer than the
// compat floor this project targets.
#[allow(unknown_lints, clippy::chunks_exact_to_as_chunks)]
fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    // Message padding: data + 0x80 + zeros up to 56 mod 64 + big-endian bit length.
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());

    // `chunks_exact` instead of `as_chunks` (stable only since 1.88) keeps the
    // crate buildable on older toolchains. Padding guarantees every 64-byte
    // block is whole, so the exact-chunks remainders are always empty.
    for block in message.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes(word.try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        for (slot, value) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(value);
        }
    }

    let mut digest = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

#[derive(Debug, Clone)]
pub struct TierInfo {
    /// Canonical tier: free | pro | ultra | teams | enterprise | raw id
    pub tier: String,
    /// Display name from the API, e.g. "Google AI Pro"
    pub name: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub expires_in: i64,
    #[serde(default)]
    pub token_type: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub id_token: Option<String>,
    #[serde(skip)]
    pub oauth_client_key: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UserInfo {
    #[serde(default)]
    pub id: Option<String>,
    pub email: String,
    pub name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub picture: Option<String>,
}

impl UserInfo {
    pub fn get_display_name(&self) -> Option<String> {
        if let Some(name) = &self.name {
            if !name.trim().is_empty() {
                return Some(name.clone());
            }
        }
        match (&self.given_name, &self.family_name) {
            (Some(given), Some(family)) => Some(format!("{} {}", given, family)),
            (Some(given), None) => Some(given.clone()),
            (None, Some(family)) => Some(family.clone()),
            (None, None) => None,
        }
    }
}

pub fn get_auth_url(
    redirect_uri: &str,
    state: Option<&str>,
    code_challenge: Option<&str>,
) -> String {
    let scopes = [
        "openid",
        "https://www.googleapis.com/auth/cloud-platform",
        "https://www.googleapis.com/auth/userinfo.email",
        "https://www.googleapis.com/auth/userinfo.profile",
        "https://www.googleapis.com/auth/cclog",
        "https://www.googleapis.com/auth/experimentsandconfigs",
    ]
    .join(" ");

    let client_id = get_client_id();
    let mut params = vec![
        ("client_id", client_id.as_str()),
        ("redirect_uri", redirect_uri),
        ("response_type", "code"),
        ("scope", &scopes),
        ("access_type", "offline"),
        ("prompt", "consent"),
    ];

    if let Some(state) = state.filter(|value| !value.trim().is_empty()) {
        params.push(("state", state));
    }
    if let Some(challenge) = code_challenge.filter(|value| !value.trim().is_empty()) {
        params.push(("code_challenge", challenge));
        params.push(("code_challenge_method", "S256"));
    }

    let url = url::Url::parse_with_params(AUTH_URL, &params).expect("Invalid Auth URL");
    url.to_string()
}

/// Turn a token-endpoint error into an actionable message. `invalid_client`
/// means the embedded OAuth client stopped working (tool-side: update or
/// override GOOGLE_CLIENT_ID/GOOGLE_CLIENT_SECRET); `invalid_grant` means the
/// account's token is expired or revoked (re-login the account).
fn classify_token_endpoint_error(action: &str, status: reqwest::StatusCode, body: &str) -> String {
    #[derive(serde::Deserialize)]
    struct OAuthErrorBody {
        error: Option<String>,
        error_description: Option<String>,
    }

    let parsed: Option<OAuthErrorBody> = serde_json::from_str(body).ok();
    let code = parsed.as_ref().and_then(|error| error.error.as_deref());
    let description = parsed
        .as_ref()
        .and_then(|error| error.error_description.as_deref())
        .map(str::trim)
        .filter(|description| !description.is_empty());
    let detail = || {
        description
            .map(|description| format!(" ({})", description))
            .unwrap_or_default()
    };

    match code {
        Some("invalid_client") => format!(
            "Google rejected this tool's OAuth client credentials (HTTP {}){}; \
             update agy-auth to the latest release, or set GOOGLE_CLIENT_ID / \
             GOOGLE_CLIENT_SECRET to a working Antigravity client",
            status.as_u16(),
            detail()
        ),
        Some("invalid_grant") => format!(
            "{} failed: the saved login is expired or revoked{}; \
             re-login this account with `agy-auth add`",
            action,
            detail()
        ),
        _ => format!("{} failed (HTTP {}): {}", action, status.as_u16(), body),
    }
}

pub async fn exchange_code(
    code: &str,
    redirect_uri: &str,
    code_verifier: Option<&str>,
) -> Result<TokenResponse, String> {
    let client = http_client();
    let client_id = get_client_id();
    let client_secret = get_client_secret();
    let mut params = vec![
        ("client_id", client_id.as_str()),
        ("client_secret", client_secret.as_str()),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("grant_type", "authorization_code"),
    ];
    if let Some(verifier) = code_verifier.filter(|value| !value.trim().is_empty()) {
        params.push(("code_verifier", verifier));
    }

    let response = client
        .post(TOKEN_URL)
        .form(&params)
        .send()
        .await
        .map_err(|e| format!("Token exchange request failed: {}", e))?;

    let status = response.status();
    if status.is_success() {
        let mut token_res = response
            .json::<TokenResponse>()
            .await
            .map_err(|e| format!("Failed to parse token response: {}", e))?;
        token_res.oauth_client_key = Some(DEFAULT_OAUTH_CLIENT_KEY.to_string());
        Ok(token_res)
    } else {
        let error_text = response.text().await.unwrap_or_default();
        Err(classify_token_endpoint_error(
            "Token exchange",
            status,
            &error_text,
        ))
    }
}

pub async fn refresh_access_token(refresh_token: &str) -> Result<TokenResponse, String> {
    let client = http_client();
    let client_id = get_client_id();
    let client_secret = get_client_secret();
    let params = [
        ("client_id", client_id.as_str()),
        ("client_secret", client_secret.as_str()),
        ("refresh_token", refresh_token),
        ("grant_type", "refresh_token"),
    ];

    let response = client
        .post(TOKEN_URL)
        .form(&params)
        .send()
        .await
        .map_err(|e| format!("Refresh token request failed: {}", e))?;

    if response.status().is_success() {
        let mut token_data = response
            .json::<TokenResponse>()
            .await
            .map_err(|e| format!("Failed to parse refresh response: {}", e))?;
        token_data.oauth_client_key = Some(DEFAULT_OAUTH_CLIENT_KEY.to_string());
        Ok(token_data)
    } else {
        let status = response.status();
        let error_text = response.text().await.unwrap_or_default();
        Err(classify_token_endpoint_error(
            "Refresh token",
            status,
            &error_text,
        ))
    }
}

pub async fn get_user_info(access_token: &str) -> Result<UserInfo, String> {
    let client = http_client();
    let response = client
        .get(USERINFO_URL)
        .bearer_auth(access_token)
        .send()
        .await
        .map_err(|e| format!("UserInfo request failed: {}", e))?;

    if response.status().is_success() {
        response
            .json::<UserInfo>()
            .await
            .map_err(|e| format!("Failed to parse user info: {}", e))
    } else {
        let error_text = response.text().await.unwrap_or_default();
        Err(format!("Failed to retrieve user info: {}", error_text))
    }
}

/// Antigravity client identity: without this User-Agent the loadCodeAssist
/// endpoint treats the token as a legacy Cloud Code client and hides the
/// Antigravity tiers (UNSUPPORTED_CLIENT).
fn antigravity_user_agent() -> String {
    #[cfg(target_os = "macos")]
    let os = "darwin";
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let os = "linux";
    #[cfg(target_os = "windows")]
    let os = "windows";

    #[cfg(target_arch = "aarch64")]
    let arch = "arm64";
    #[cfg(not(target_arch = "aarch64"))]
    let arch = "amd64";

    format!("antigravity/hub/2.9.1 {}/{}", os, arch)
}

/// Fetch the account's Antigravity subscription tier via the Cloud Code
/// internal API. Same call the IDE makes on startup; read-only.
pub async fn fetch_tier(access_token: &str) -> Result<TierInfo, String> {
    #[derive(Debug, serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct TierEntry {
        #[serde(default)]
        id: Option<String>,
        #[serde(default)]
        name: Option<String>,
    }
    #[derive(Debug, serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct LoadCodeAssistResponse {
        #[serde(default)]
        current_tier: Option<TierEntry>,
        #[serde(default)]
        paid_tier: Option<TierEntry>,
    }

    let client = http_client();
    let body = serde_json::json!({ "metadata": { "ideType": "ANTIGRAVITY" } });
    let response = client
        .post(LOAD_CODE_ASSIST_URL)
        .header("User-Agent", antigravity_user_agent())
        .bearer_auth(access_token)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("Tier request failed: {}", e))?;

    let status = response.status();
    if !status.is_success() {
        let error_text = response.text().await.unwrap_or_default();
        return Err(format!("Tier request failed ({}): {}", status, error_text));
    }

    let parsed = response
        .json::<LoadCodeAssistResponse>()
        .await
        .map_err(|e| format!("Failed to parse tier response: {}", e))?;

    // Prefer paidTier (the effective subscription) over currentTier metadata.
    let (raw_id, name) = match parsed.paid_tier.as_ref().filter(|t| {
        !t.id
            .as_deref()
            .map(str::trim)
            .unwrap_or_default()
            .is_empty()
    }) {
        Some(paid) => (
            paid.id.clone().unwrap_or_default(),
            paid.name.clone().filter(|s| !s.trim().is_empty()),
        ),
        None => match parsed.current_tier.as_ref().and_then(|t| t.id.clone()) {
            Some(id) => (
                id,
                parsed
                    .current_tier
                    .as_ref()
                    .and_then(|t| t.name.clone())
                    .filter(|s| !s.trim().is_empty()),
            ),
            None => ("free-tier".to_string(), None),
        },
    };

    Ok(TierInfo {
        tier: super::models::canonicalize_tier(&raw_id),
        name,
    })
}

/// Return a token guaranteed to be fresh for at least the next few minutes,
/// plus whether it was actually refreshed against the token endpoint (`true`)
/// or simply reused because it is still valid (`false`).
pub async fn ensure_fresh_token(
    current_token: &super::models::TokenData,
) -> Result<(super::models::TokenData, bool), String> {
    let now = chrono::Utc::now().timestamp();
    if current_token.expiry_timestamp > now + 300 {
        return Ok((current_token.clone(), false));
    }

    let response = refresh_access_token(&current_token.refresh_token).await?;
    // Google may rotate the refresh token on a refresh grant; keep the new
    // value whenever the server returns one, otherwise stay on the old one.
    let refresh_token = response
        .refresh_token
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| current_token.refresh_token.clone());
    let mut token = super::models::TokenData::new(
        response.access_token,
        refresh_token,
        response.expires_in,
        current_token.email.clone(),
    )
    .with_oauth_metadata(
        response.oauth_client_key,
        response.id_token.or_else(|| current_token.id_token.clone()),
    );
    token.is_gcp_tos = current_token.is_gcp_tos;
    token.project_id = current_token.project_id.clone();
    Ok((token, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(code: u16) -> reqwest::StatusCode {
        reqwest::StatusCode::from_u16(code).expect("valid status")
    }

    #[test]
    fn invalid_client_points_at_the_tool() {
        let message = classify_token_endpoint_error(
            "Refresh token",
            status(401),
            r#"{"error":"invalid_client","error_description":"Unauthorized"}"#,
        );
        assert!(message.contains("OAuth client credentials"), "{}", message);
        assert!(message.contains("GOOGLE_CLIENT_ID"), "{}", message);
    }

    #[test]
    fn invalid_grant_points_at_the_account() {
        let message = classify_token_endpoint_error(
            "Refresh token",
            status(400),
            r#"{"error":"invalid_grant","error_description":"Token has been expired or revoked."}"#,
        );
        assert!(message.contains("expired or revoked"), "{}", message);
        assert!(message.contains("agy-auth add"), "{}", message);
        assert!(
            message.contains("Token has been expired or revoked"),
            "{}",
            message
        );
    }

    #[test]
    fn unknown_errors_keep_the_raw_body() {
        let body = r#"{"error":"unreachable_network"}"#;
        let message = classify_token_endpoint_error("Token exchange", status(503), body);
        assert!(message.contains("HTTP 503"), "{}", message);
        assert!(message.contains(body), "{}", message);
    }

    #[test]
    fn non_json_errors_keep_the_raw_body() {
        let message =
            classify_token_endpoint_error("Token exchange", status(500), "gateway exploded");
        assert!(message.contains("gateway exploded"), "{}", message);
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        // FIPS 180-4 / NIST CSHAKE test vectors.
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha256_matches_long_input_vector() {
        // 'a' repeated one million times (classic FIPS vector).
        let data = vec![b'a'; 1_000_000];
        assert_eq!(
            hex(&sha256(&data)),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn pkce_matches_rfc7636_appendix_b() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()));
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn generate_pkce_meets_rfc7636_constraints() {
        let pair = generate_pkce();
        assert_eq!(pair.verifier.len(), 43);
        assert!(pair.verifier.bytes().all(|b| b.is_ascii_alphanumeric()
            || b == b'-'
            || b == b'_'
            || b == b'.'
            || b == b'~'));
        // Challenge must verify against the verifier (S256 binding).
        assert_eq!(
            pair.challenge,
            URL_SAFE_NO_PAD.encode(sha256(pair.verifier.as_bytes()))
        );
        // CSPRNG-backed: two generations must differ.
        assert_ne!(pair.verifier, generate_pkce().verifier);
    }

    #[test]
    fn auth_url_carries_pkce_only_when_challenge_given() {
        let with_pkce = get_auth_url(
            "http://localhost:9/oauth-callback",
            Some("state1"),
            Some("challenge1"),
        );
        assert!(
            with_pkce.contains("code_challenge=challenge1"),
            "{with_pkce}"
        );
        assert!(
            with_pkce.contains("code_challenge_method=S256"),
            "{with_pkce}"
        );

        let without_pkce = get_auth_url("http://localhost:9/oauth-callback", Some("state1"), None);
        assert!(!without_pkce.contains("code_challenge"), "{without_pkce}");
    }
}
