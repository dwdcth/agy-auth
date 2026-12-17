use base64::{engine::general_purpose, Engine as _};

/// Protobuf Varint encoding
pub fn encode_varint(mut value: u64) -> Vec<u8> {
    let mut buf = Vec::new();
    while value >= 0x80 {
        buf.push((value & 0x7F | 0x80) as u8);
        value >>= 7;
    }
    buf.push(value as u8);
    buf
}

/// Encode length-delimited field (wire_type = 2)
pub fn encode_len_delim_field(field_num: u32, data: &[u8]) -> Vec<u8> {
    let tag = (field_num << 3) | 2;
    let mut f = encode_varint(tag as u64);
    f.extend(encode_varint(data.len() as u64));
    f.extend_from_slice(data);
    f
}

/// Encode string field (wire_type = 2)
pub fn encode_string_field(field_num: u32, value: &str) -> Vec<u8> {
    encode_len_delim_field(field_num, value.as_bytes())
}

/// Encode Varint field (wire_type = 0)
pub fn encode_varint_field(field_num: u32, value: u64) -> Vec<u8> {
    let tag = field_num << 3;
    let mut field = encode_varint(tag as u64);
    field.extend(encode_varint(value));
    field
}

/// Read Protobuf Varint
pub fn read_varint(data: &[u8], offset: usize) -> Result<(u64, usize), String> {
    let mut result = 0u64;
    let mut shift = 0u32;
    let mut pos = offset;

    loop {
        if pos >= data.len() {
            return Err("Incomplete protobuf varint".to_string());
        }
        let byte = data[pos];
        // A varint occupies at most 10 bytes, and the 10th may only carry a
        // single value bit; anything beyond would shift past 64 bits (debug
        // panic) or silently wrap (release).
        if shift >= 64 || (shift == 63 && (byte & 0x7F) > 1) {
            return Err("Protobuf varint overflow".to_string());
        }
        result |= ((byte & 0x7F) as u64) << shift;
        pos += 1;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
    }

    Ok((result, pos))
}

/// Resolve a length-delimited field's `[start, end)` byte range, rejecting
/// lengths that overflow `usize` or run past the end of `data`.
fn length_delimited_range(data: &[u8], offset: usize) -> Result<(usize, usize), String> {
    let (length, content_offset) = read_varint(data, offset)?;
    let length = usize::try_from(length).map_err(|_| "Protobuf length overflow".to_string())?;
    let end = content_offset
        .checked_add(length)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| "Incomplete protobuf length-delimited field".to_string())?;
    Ok((content_offset, end))
}

/// Skip Protobuf field
pub fn skip_field(data: &[u8], offset: usize, wire_type: u8) -> Result<usize, String> {
    match wire_type {
        0 => {
            // Varint
            let (_, new_offset) = read_varint(data, offset)?;
            Ok(new_offset)
        }
        1 => {
            // 64-bit
            offset
                .checked_add(8)
                .filter(|&end| end <= data.len())
                .ok_or_else(|| "Incomplete protobuf fixed64 field".to_string())
        }
        2 => {
            // Length-delimited
            let (_, end) = length_delimited_range(data, offset)?;
            Ok(end)
        }
        5 => {
            // 32-bit
            offset
                .checked_add(4)
                .filter(|&end| end <= data.len())
                .ok_or_else(|| "Incomplete protobuf fixed32 field".to_string())
        }
        _ => Err(format!("Unknown wire_type: {}", wire_type)),
    }
}

/// Create OAuthTokenInfo message with official metadata
pub fn create_oauth_info_with_metadata(
    access_token: &str,
    refresh_token: &str,
    expiry: i64,
    is_gcp_tos: Option<bool>,
    id_token: Option<&str>,
    email: Option<&str>,
) -> Vec<u8> {
    let mut is_gcp_tos = is_gcp_tos.unwrap_or(false);
    if let Some(email) = email.map(str::trim).filter(|value| !value.is_empty()) {
        let lower = email.to_ascii_lowercase();
        if lower.ends_with("@gmail.com") || lower.ends_with("@googlemail.com") {
            is_gcp_tos = false;
        }
    }

    // Field 1: access_token (string, wire_type = 2)
    let field1 = encode_string_field(1, access_token);

    // Field 2: token_type (string, fixed value "Bearer", wire_type = 2)
    let field2 = encode_string_field(2, "Bearer");

    // Field 3: refresh_token (string, wire_type = 2)
    let field3 = encode_string_field(3, refresh_token);

    // Field 4: expiry (nested Timestamp message, wire_type = 2)
    let mut timestamp_msg = encode_varint_field(1, expiry as u64);
    timestamp_msg.extend(encode_varint_field(2, 0));

    let field4 = encode_len_delim_field(4, &timestamp_msg);

    let mut oauth_info = Vec::new();
    oauth_info.extend(field1);
    oauth_info.extend(field2);
    oauth_info.extend(field3);
    oauth_info.extend(field4);
    if let Some(id_token) = id_token.map(str::trim).filter(|value| !value.is_empty()) {
        oauth_info.extend(encode_string_field(5, id_token));
    }
    if is_gcp_tos {
        oauth_info.extend(encode_varint_field(6, 1));
    }
    oauth_info
}

/// Create unified-state Topic.data entry
pub fn create_unified_topic_entry(sentinel_key: &str, payload: &[u8]) -> Vec<u8> {
    let row = encode_string_field(1, &general_purpose::STANDARD.encode(payload));
    let entry = [
        encode_string_field(1, sentinel_key),
        encode_len_delim_field(2, &row),
    ]
    .concat();
    encode_len_delim_field(1, &entry)
}

/// Create minimal UserStatus payload
pub fn create_minimal_user_status_payload(email: &str) -> Vec<u8> {
    [encode_string_field(3, email), encode_string_field(7, email)].concat()
}

/// Remove specified map entry from Topic.data, keeping other sentinel rows intact
pub fn remove_unified_topic_entry(data: &[u8], target_key: &str) -> Result<Vec<u8>, String> {
    let mut result = Vec::new();
    let mut offset = 0;

    while offset < data.len() {
        let start_offset = offset;
        let (tag, new_offset) = read_varint(data, offset)?;
        let wire_type = (tag & 7) as u8;
        let field_num = (tag >> 3) as u32;
        let next_offset = skip_field(data, new_offset, wire_type)?;

        let should_remove = if field_num == 1 && wire_type == 2 {
            let (content_offset, end) = length_delimited_range(data, new_offset)?;
            let entry = &data[content_offset..end];
            unified_topic_entry_key(entry) == Some(target_key)
        } else {
            false
        };

        if !should_remove {
            result.extend_from_slice(&data[start_offset..next_offset]);
        }
        offset = next_offset;
    }

    Ok(result)
}

fn unified_topic_entry_key(data: &[u8]) -> Option<&str> {
    let mut offset = 0;
    while offset < data.len() {
        let (tag, new_offset) = read_varint(data, offset).ok()?;
        let wire_type = (tag & 7) as u8;
        let field_num = (tag >> 3) as u32;

        if field_num == 1 && wire_type == 2 {
            let (content_offset, end) = length_delimited_range(data, new_offset).ok()?;
            return std::str::from_utf8(&data[content_offset..end]).ok();
        }

        offset = skip_field(data, new_offset, wire_type).ok()?;
    }

    None
}

/// Extract refresh_token from `antigravityUnifiedStateSync.oauthToken` blob.
/// Primary path: Topic.data[oauthTokenInfoSentinelKey].Row.value = base64(OAuthTokenInfo), field 3.
/// Fallback: walk length-delimited fields looking for a Google refresh token (`1//...`).
pub fn extract_refresh_token_from_unified_oauth_token(data: &[u8]) -> Option<String> {
    if let Some(token) = extract_refresh_token_via_sentinel(data) {
        return Some(token);
    }
    scan_refresh_token_strings(data)
}

fn extract_refresh_token_via_sentinel(data: &[u8]) -> Option<String> {
    let mut offset = 0;
    while offset < data.len() {
        let (tag, new_offset) = read_varint(data, offset).ok()?;
        let wire_type = (tag & 7) as u8;
        let field_num = (tag >> 3) as u32;

        if field_num == 1 && wire_type == 2 {
            let (content_offset, end) = length_delimited_range(data, new_offset).ok()?;
            let entry = &data[content_offset..end];
            if let Some(refresh_token) = extract_refresh_token_from_unified_entry(entry) {
                return Some(refresh_token);
            }
        }

        offset = skip_field(data, new_offset, wire_type).ok()?;
    }

    None
}

fn extract_refresh_token_from_unified_entry(data: &[u8]) -> Option<String> {
    let mut offset = 0;
    let mut sentinel_matched = false;
    let mut row_data: Option<Vec<u8>> = None;

    while offset < data.len() {
        let (tag, new_offset) = read_varint(data, offset).ok()?;
        let wire_type = (tag & 7) as u8;
        let field_num = (tag >> 3) as u32;

        if wire_type == 2 {
            let (content_offset, end) = length_delimited_range(data, new_offset).ok()?;
            let value = &data[content_offset..end];
            if field_num == 1 {
                if let Ok(key) = std::str::from_utf8(value) {
                    // Official sentinel written by agy-auth / cockpit inject path.
                    // Also accept native IDE variants that embed OAuthTokenInfo the same way.
                    sentinel_matched = key == "oauthTokenInfoSentinelKey"
                        || key.contains("oauthToken")
                        || key.contains("authState");
                }
            } else if field_num == 2 {
                row_data = Some(value.to_vec());
            }
        }

        offset = skip_field(data, new_offset, wire_type).ok()?;
    }

    if !sentinel_matched {
        return None;
    }

    let row_data = row_data?;
    let oauth_info_b64 = extract_string_field(&row_data, 1)?;
    let oauth_info = general_purpose::STANDARD.decode(oauth_info_b64).ok()?;
    extract_string_field(&oauth_info, 3).filter(|s| looks_like_refresh_token(s))
}

fn extract_string_field(data: &[u8], target_field: u32) -> Option<String> {
    let mut offset = 0;
    while offset < data.len() {
        let (tag, new_offset) = read_varint(data, offset).ok()?;
        let wire_type = (tag & 7) as u8;
        let field_num = (tag >> 3) as u32;

        if field_num == target_field && wire_type == 2 {
            let (content_offset, end) = length_delimited_range(data, new_offset).ok()?;
            let value = &data[content_offset..end];
            return String::from_utf8(value.to_vec()).ok();
        }

        offset = skip_field(data, new_offset, wire_type).ok()?;
    }

    None
}

fn looks_like_refresh_token(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.starts_with("1//") && trimmed.len() >= 20
}

fn scan_refresh_token_strings(data: &[u8]) -> Option<String> {
    fn walk(data: &[u8], depth: usize) -> Option<String> {
        if depth > 8 {
            return None;
        }
        let mut offset = 0;
        while offset < data.len() {
            let (tag, new_offset) = match read_varint(data, offset) {
                Ok(v) => v,
                Err(_) => break,
            };
            let wire_type = (tag & 7) as u8;
            let field_num = (tag >> 3) as u32;

            if wire_type == 2 {
                let (content_offset, end) = match length_delimited_range(data, new_offset) {
                    Ok(range) => range,
                    Err(_) => break,
                };
                let value = &data[content_offset..end];

                if let Ok(s) = std::str::from_utf8(value) {
                    if looks_like_refresh_token(s) {
                        return Some(s.trim().to_string());
                    }
                    // Nested base64(OAuthTokenInfo) commonly appears as field 1 of Row.
                    // The recursive walk below already scans every string field of the
                    // decoded payload, including the refresh-token field.
                    if field_num == 1 && s.len() > 40 {
                        if let Ok(decoded) = general_purpose::STANDARD.decode(s.trim()) {
                            if let Some(token) = walk(&decoded, depth + 1) {
                                return Some(token);
                            }
                        }
                    }
                }

                if let Some(token) = walk(value, depth + 1) {
                    return Some(token);
                }

                offset = end;
            } else {
                offset = match skip_field(data, new_offset, wire_type) {
                    Ok(v) => v,
                    Err(_) => break,
                };
            }
        }
        None
    }

    walk(data, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Walk the top-level fields of a protobuf message, returning the byte
    /// range of the first length-delimited field with the given number.
    fn find_len_delim_field(data: &[u8], target_field: u32) -> Option<(usize, usize)> {
        let mut offset = 0;
        while offset < data.len() {
            let (tag, new_offset) = read_varint(data, offset).ok()?;
            let field_num = (tag >> 3) as u32;
            let wire_type = (tag & 7) as u8;
            if field_num == target_field && wire_type == 2 {
                return length_delimited_range(data, new_offset).ok();
            }
            offset = skip_field(data, new_offset, wire_type).ok()?;
        }
        None
    }

    /// True when the message carries a varint field with the given number.
    fn has_varint_field(data: &[u8], target_field: u32) -> bool {
        let mut offset = 0;
        while offset < data.len() {
            let (tag, new_offset) = match read_varint(data, offset) {
                Ok(v) => v,
                Err(_) => return false,
            };
            let field_num = (tag >> 3) as u32;
            let wire_type = (tag & 7) as u8;
            if field_num == target_field && wire_type == 0 {
                return true;
            }
            offset = match skip_field(data, new_offset, wire_type) {
                Ok(next) => next,
                Err(_) => return false,
            };
        }
        false
    }

    fn sample_oauth_info() -> Vec<u8> {
        create_oauth_info_with_metadata(
            "ya29.access-token",
            "1//0grefresh-token-abcdef",
            1_800_000_000,
            None,
            None,
            None,
        )
    }

    fn sample_unified_topic_data() -> Vec<u8> {
        let oauth_info = sample_oauth_info();
        let row = encode_string_field(1, &general_purpose::STANDARD.encode(&oauth_info));
        let entry = [
            encode_string_field(1, "oauthTokenInfoSentinelKey"),
            encode_len_delim_field(2, &row),
        ]
        .concat();
        encode_len_delim_field(1, &entry)
    }

    #[test]
    fn varint_round_trip_including_max() {
        for value in [
            0u64,
            1,
            127,
            128,
            300,
            1_800_000_000,
            u32::MAX as u64,
            u64::MAX,
        ] {
            let encoded = encode_varint(value);
            let (decoded, consumed) = read_varint(&encoded, 0).unwrap();
            assert_eq!(decoded, value, "round trip failed for {}", value);
            assert_eq!(consumed, encoded.len());
        }
    }

    #[test]
    fn varint_overflow_is_rejected() {
        // 11 continuation bytes: beyond the 10-byte varint limit.
        assert!(read_varint(&[0x80u8; 11], 0).is_err());

        // A 10th byte carrying value bits above 1 would shift past 64 bits.
        let mut bytes = [0x80u8; 10];
        bytes[9] = 0x82;
        assert!(read_varint(&bytes, 0).is_err());

        // The legal boundary still decodes: u64::MAX is 9x 0xFF + 0x01.
        let mut max = [0xFFu8; 10];
        max[9] = 0x01;
        assert_eq!(read_varint(&max, 0).unwrap().0, u64::MAX);
    }

    #[test]
    fn truncated_varint_is_rejected() {
        assert!(read_varint(&[], 0).is_err());
        assert!(read_varint(&[0x80], 0).is_err());
    }

    #[test]
    fn string_field_round_trip() {
        let encoded = encode_string_field(3, "hello \u{1F680} world");
        assert_eq!(
            extract_string_field(&encoded, 3).as_deref(),
            Some("hello \u{1F680} world")
        );
        // Wrong field number is not returned.
        assert!(extract_string_field(&encoded, 4).is_none());
    }

    #[test]
    fn skip_field_rejects_out_of_bounds_and_unknown_wire_types() {
        // fixed64 / fixed32 past the end of the buffer.
        assert!(skip_field(&[0u8; 7], 0, 1).is_err());
        assert!(skip_field(&[0u8; 7], 4, 1).is_err());
        assert!(skip_field(&[0u8; 3], 0, 5).is_err());
        // Length-delimited content past the end.
        assert!(skip_field(&[16], 0, 2).is_err());
        // Huge lengths must neither overflow nor pass.
        let mut huge = encode_varint(u64::MAX);
        huge.extend_from_slice(&[0u8; 8]);
        assert!(skip_field(&huge, 0, 2).is_err());
        // Unknown / deprecated wire types (groups) are rejected.
        for wire in [3u8, 4, 6, 7] {
            assert!(skip_field(&[0u8; 8], 0, wire).is_err());
        }
        // In-bounds fixed-width fields still skip exactly their size.
        assert_eq!(skip_field(&[0u8; 8], 0, 1).unwrap(), 8);
        assert_eq!(skip_field(&[0u8; 8], 0, 5).unwrap(), 4);
    }

    #[test]
    fn oauth_info_fields_round_trip() {
        let expiry: i64 = 1_800_000_000;
        let info = sample_oauth_info();

        assert_eq!(
            extract_string_field(&info, 1).as_deref(),
            Some("ya29.access-token")
        );
        assert_eq!(extract_string_field(&info, 2).as_deref(), Some("Bearer"));
        assert_eq!(
            extract_string_field(&info, 3).as_deref(),
            Some("1//0grefresh-token-abcdef")
        );

        // Field 4 nests a Timestamp { seconds: expiry (field 1), nanos: 0 (field 2) };
        // the encoding must stay byte-compatible with the native client.
        let (start, end) = find_len_delim_field(&info, 4).expect("field 4 present");
        let timestamp = &info[start..end];
        let (tag, offset) = read_varint(timestamp, 0).unwrap();
        // Tag = (field 1 << 3) | wire type 0.
        assert_eq!(tag, 1 << 3);
        let (seconds, offset) = read_varint(timestamp, offset).unwrap();
        assert_eq!(seconds, expiry as u64);
        let (tag, offset) = read_varint(timestamp, offset).unwrap();
        // Tag = (field 2 << 3) | wire type 0.
        assert_eq!(tag, 2 << 3);
        let (nanos, end) = read_varint(timestamp, offset).unwrap();
        assert_eq!(nanos, 0);
        assert_eq!(end, timestamp.len());
    }

    #[test]
    fn gmail_accounts_never_carry_gcp_tos_flag() {
        let forced = create_oauth_info_with_metadata(
            "a",
            "1//0grefresh-token-abcdef",
            0,
            Some(true),
            None,
            Some("dev@example.com"),
        );
        assert!(has_varint_field(&forced, 6));

        let gmail = create_oauth_info_with_metadata(
            "a",
            "1//0grefresh-token-abcdef",
            0,
            Some(true),
            None,
            Some("User@Gmail.com"),
        );
        assert!(!has_varint_field(&gmail, 6));
    }

    #[test]
    fn remove_entry_keeps_other_sentinels() {
        let keep = create_unified_topic_entry("userStatusSentinelKey", b"status-payload");
        let target = create_unified_topic_entry("oauthTokenInfoSentinelKey", b"secret");
        let mut data = keep.clone();
        data.extend_from_slice(&target);

        let cleaned = remove_unified_topic_entry(&data, "oauthTokenInfoSentinelKey").unwrap();
        assert_eq!(cleaned, keep);

        // Removing a key that is not present leaves everything untouched.
        let untouched = remove_unified_topic_entry(&data, "missing").unwrap();
        assert_eq!(untouched, data);
    }

    #[test]
    fn remove_entry_removes_all_matching_copies() {
        let target = create_unified_topic_entry("dup", b"x");
        let mut data = target.clone();
        data.extend_from_slice(&target);
        let cleaned = remove_unified_topic_entry(&data, "dup").unwrap();
        assert!(cleaned.is_empty());
    }

    #[test]
    fn remove_entry_rejects_corrupt_input() {
        // Field 1 (len-delimited) claiming 200 bytes in a 4-byte buffer.
        let data = [0x0Au8, 0xC8, 0x01, 0x01];
        assert!(remove_unified_topic_entry(&data, "k").is_err());
    }

    #[test]
    fn extracts_refresh_token_from_unified_oauth_token() {
        let token = extract_refresh_token_from_unified_oauth_token(&sample_unified_topic_data());
        assert_eq!(token.as_deref(), Some("1//0grefresh-token-abcdef"));
    }

    #[test]
    fn scan_finds_refresh_token_without_sentinel() {
        // Fallback path: a bare string field containing a refresh token.
        let data = encode_string_field(9, "1//0gfallback-refresh-token");
        let token = extract_refresh_token_from_unified_oauth_token(&data);
        assert_eq!(token.as_deref(), Some("1//0gfallback-refresh-token"));

        // Nested one level deep inside a message.
        let nested = encode_len_delim_field(2, &data);
        assert_eq!(
            extract_refresh_token_from_unified_oauth_token(&nested).as_deref(),
            Some("1//0gfallback-refresh-token")
        );

        // Nothing that looks like a refresh token -> None.
        assert!(extract_refresh_token_from_unified_oauth_token(b"").is_none());
        assert!(
            extract_refresh_token_from_unified_oauth_token(&encode_string_field(1, "short"))
                .is_none()
        );
    }

    #[test]
    fn extract_tolerates_truncated_and_malformed_input() {
        let data = sample_unified_topic_data();

        // Every truncation must return without panicking.
        for cut in 0..data.len() {
            let _ = extract_refresh_token_from_unified_oauth_token(&data[..cut]);
            let _ = remove_unified_topic_entry(&data[..cut], "oauthTokenInfoSentinelKey");
        }

        // Single-byte corruption must not panic either.
        for i in 0..data.len() {
            let mut corrupted = data.clone();
            corrupted[i] ^= 0xFF;
            let _ = extract_refresh_token_from_unified_oauth_token(&corrupted);
            let _ = remove_unified_topic_entry(&corrupted, "oauthTokenInfoSentinelKey");
        }
    }
}
