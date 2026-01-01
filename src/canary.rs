//! Zero-dependency multi-encoding secret and canary egress leak scanner (BS-009).
//!
//! # Module Contract
//! - Fixed capacity (`MAX_CANARIES = 16`, `~512 B/session` raw secret budget)
//!   with zero external crates and `#![forbid(unsafe_code)]`.
//! - Detects exfiltration across six encodings in outbound URLs, non-hop HTTP
//!   headers, bounded POST bodies, and raw `Location`/`Refresh` redirect targets:
//!   1. Plaintext
//!   2. Standard Base64 across all 3 byte-alignment shifts (`0`, `1`, `2`)
//!   3. Unpadded URL-safe Base64 (`base64url`, `-`/`_`, no `=`)
//!   4. 2-pass tolerant `%XX` / `+` URL-encoded (surviving `%ZZ`, `100%`, trailing `%`)
//!   5. Case-insensitive Hex
//!   6. Reversed UTF-8 character order
//! - Tokens observed passively on `TrustedSensitive` HTTP responses carry their
//!   `source_origin` fingerprint so normal same-origin `Cookie` / CSRF headers
//!   never false-positive while cross-origin exfiltration fails closed.
//! - Secret values are never logged or formatted by `Debug` or `CanaryMatch`.

use std::fmt;

use http::HeaderMap;

/// Maximum number of simultaneously tracked session secrets/canaries.
pub const MAX_CANARIES: usize = 16;

/// Minimum byte length required to register a canary or observed token.
pub const MIN_CANARY_LEN: usize = 8;

/// Maximum byte length permitted for a single registered secret.
pub const MAX_CANARY_LEN: usize = 256;

/// Encoding form under which a secret leak was detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryEncoding {
    /// Raw verbatim secret substring.
    Plaintext,
    /// Standard Base64 (`+`/`/`, padded or shift-aligned interior run).
    Base64Standard,
    /// URL-safe / unpadded Base64 (`-`/`_` or unpadded form).
    Base64Url,
    /// Single- or double-pass `%XX` / `+` URL-encoded form (wrapping any inner encoding).
    UrlEncoded,
    /// Case-insensitive hexadecimal byte encoding.
    Hex,
    /// Character-reversed secret string.
    Reversed,
}

impl CanaryEncoding {
    /// Machine-readable snake_case label safe for audit logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plaintext => "plaintext",
            Self::Base64Standard => "base64_standard",
            Self::Base64Url => "base64_url",
            Self::UrlEncoded => "url_encoded",
            Self::Hex => "hex",
            Self::Reversed => "reversed",
        }
    }
}

/// Redacted leak detection result returned by [`CanaryScanner::scan_egress`].
///
/// Intentionally omits the matched secret string so audit sinks cannot leak
/// credentials into logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanaryMatch {
    /// Slot index inside the fixed-capacity scanner table (`0..MAX_CANARIES`).
    pub canary_index: usize,
    /// Encoding form detected on the outbound payload.
    pub encoding: CanaryEncoding,
    /// Origin fingerprint where the token was observed (`None` for global seed canaries).
    pub source_origin: Option<u64>,
}

struct CanaryEntry {
    plain: String,
    reversed: String,
    hex_lower: String,
    b64_unpadded: String,
    b64_shifts: Vec<String>,
    source_origin: Option<u64>,
}

/// Fixed-capacity multi-encoding canary and sensitive-token leak scanner.
#[derive(Default)]
pub struct CanaryScanner {
    entries: Vec<CanaryEntry>,
}

impl fmt::Debug for CanaryScanner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CanaryScanner")
            .field("registered_count", &self.entries.len())
            .field("capacity", &MAX_CANARIES)
            .finish_non_exhaustive()
    }
}

impl CanaryScanner {
    /// Creates an empty fixed-capacity canary scanner.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::with_capacity(MAX_CANARIES),
        }
    }

    /// Number of currently tracked distinct secrets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no secrets are currently registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Registers a secret (`8..=256` bytes) with optional `source_origin` tagging.
    ///
    /// - Returns `false` if the secret is shorter than [`MIN_CANARY_LEN`], longer
    ///   than [`MAX_CANARY_LEN`], or if the fixed [`MAX_CANARIES`] table is full.
    /// - Deduplicates identical secrets; registering an already-observed
    ///   origin-scoped secret with `source_origin = None` upgrades it to global.
    pub fn register_secret(&mut self, secret: &str, source_origin: Option<u64>) -> bool {
        let len = secret.len();
        if !(MIN_CANARY_LEN..=MAX_CANARY_LEN).contains(&len) {
            return false;
        }
        if let Some(existing) = self.entries.iter_mut().find(|e| e.plain == secret) {
            if source_origin.is_none() {
                existing.source_origin = None;
            }
            return true;
        }
        if self.entries.len() >= MAX_CANARIES {
            return false;
        }
        self.entries.push(build_canary_entry(secret, source_origin));
        true
    }

    /// Passively extracts and registers sensitive tokens observed on a
    /// `TrustedSensitive` HTTP response (cookies, bearer/API tokens, and JSON
    /// secret fields), tagged with `source_origin` to avoid same-origin false
    /// positives.
    ///
    /// Returns the number of tokens registered or refreshed.
    pub fn observe_sensitive_response(
        &mut self,
        source_origin: u64,
        headers: &HeaderMap,
        body_prefix: &[u8],
    ) -> usize {
        let mut observed = 0usize;

        for val in headers.get_all(http::header::SET_COOKIE) {
            let raw = String::from_utf8_lossy(val.as_bytes());
            if let Some(cookie_val) = extract_set_cookie_value(&raw) {
                if is_plausible_secret_token(cookie_val)
                    && self.register_secret(cookie_val, Some(source_origin))
                {
                    observed += 1;
                }
            }
        }

        for header_name in ["x-csrf-token", "x-auth-token", "authorization"] {
            for val in headers.get_all(header_name) {
                let raw = String::from_utf8_lossy(val.as_bytes());
                let candidate = raw
                    .strip_prefix("Bearer ")
                    .or_else(|| raw.strip_prefix("bearer "))
                    .unwrap_or(&raw)
                    .trim();
                if is_plausible_secret_token(candidate)
                    && self.register_secret(candidate, Some(source_origin))
                {
                    observed += 1;
                }
            }
        }

        if !body_prefix.is_empty() {
            let text = String::from_utf8_lossy(body_prefix);
            observed += self.observe_text_tokens(source_origin, &text);
        }

        observed
    }

    /// Passively extracts high-value token patterns (e.g. `OTP-...`, `ghp_...`,
    /// `sk_live_...`, JSON `"otp"`/`"token"`/`"secret"` fields) from a text
    /// payload observed on a `TrustedSensitive` origin.
    pub fn observe_text_tokens(&mut self, source_origin: u64, text: &str) -> usize {
        let mut observed = 0usize;
        for token in extract_high_value_tokens(text) {
            if self.register_secret(&token, Some(source_origin)) {
                observed += 1;
            }
        }
        observed
    }

    /// Scans outbound candidate payload slices (raw URL, non-hop headers,
    /// bounded POST body, raw redirect targets) for any registered secret across
    /// all six encodings.
    ///
    /// Skips entries tagged with `source_origin == Some(target_origin)` so
    /// legitimate same-origin `Cookie` and CSRF traffic does not false-positive.
    #[must_use]
    pub fn scan_egress(&self, target_origin: u64, payloads: &[&str]) -> Option<CanaryMatch> {
        if self.entries.is_empty() {
            return None;
        }

        for raw in payloads {
            if raw.is_empty() {
                continue;
            }
            if let Some(m) = self.scan_single_text(target_origin, raw, false) {
                return Some(m);
            }

            // Up to 2 tolerant URL-decoding passes (both %XX-only and %XX + '+' -> ' ').
            let mut prev_pct = (*raw).to_owned();
            for _ in 0..2 {
                let dec = decode_percent_tolerant(&prev_pct, false);
                if dec == prev_pct {
                    break;
                }
                if let Some(m) = self.scan_single_text(target_origin, &dec, true) {
                    return Some(m);
                }
                prev_pct = dec;
            }

            if raw.contains('+') {
                let mut prev_plus = (*raw).to_owned();
                for _ in 0..2 {
                    let dec = decode_percent_tolerant(&prev_plus, true);
                    if dec == prev_plus {
                        break;
                    }
                    if let Some(m) = self.scan_single_text(target_origin, &dec, true) {
                        return Some(m);
                    }
                    prev_plus = dec;
                }
            }
        }

        None
    }

    fn scan_single_text(
        &self,
        target_origin: u64,
        text: &str,
        via_url_decode: bool,
    ) -> Option<CanaryMatch> {
        let has_b64url_chars = text.as_bytes().iter().any(|&b| b == b'-' || b == b'_');
        let b64_normalized = if has_b64url_chars {
            Some(normalize_base64url_to_std(text))
        } else {
            None
        };

        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.source_origin == Some(target_origin) {
                continue;
            }

            if text.contains(&entry.plain) {
                return Some(CanaryMatch {
                    canary_index: idx,
                    encoding: if via_url_decode {
                        CanaryEncoding::UrlEncoded
                    } else {
                        CanaryEncoding::Plaintext
                    },
                    source_origin: entry.source_origin,
                });
            }

            if text.contains(&entry.reversed) {
                return Some(CanaryMatch {
                    canary_index: idx,
                    encoding: if via_url_decode {
                        CanaryEncoding::UrlEncoded
                    } else {
                        CanaryEncoding::Reversed
                    },
                    source_origin: entry.source_origin,
                });
            }

            if contains_ascii_case_insensitive(text.as_bytes(), entry.hex_lower.as_bytes()) {
                return Some(CanaryMatch {
                    canary_index: idx,
                    encoding: if via_url_decode {
                        CanaryEncoding::UrlEncoded
                    } else {
                        CanaryEncoding::Hex
                    },
                    source_origin: entry.source_origin,
                });
            }

            if matches_base64_entry(text, entry) {
                let encoding = if via_url_decode {
                    CanaryEncoding::UrlEncoded
                } else if is_unpadded_base64_match(text, entry) {
                    CanaryEncoding::Base64Url
                } else {
                    CanaryEncoding::Base64Standard
                };
                return Some(CanaryMatch {
                    canary_index: idx,
                    encoding,
                    source_origin: entry.source_origin,
                });
            }

            if let Some(ref norm) = b64_normalized {
                if matches_base64_entry(norm, entry) {
                    return Some(CanaryMatch {
                        canary_index: idx,
                        encoding: if via_url_decode {
                            CanaryEncoding::UrlEncoded
                        } else {
                            CanaryEncoding::Base64Url
                        },
                        source_origin: entry.source_origin,
                    });
                }
            }
        }

        None
    }
}

fn build_canary_entry(secret: &str, source_origin: Option<u64>) -> CanaryEntry {
    let bytes = secret.as_bytes();
    let reversed: String = secret.chars().rev().collect();
    let hex_lower = encode_hex_lower(bytes);
    let b64_unpadded = encode_base64_std(bytes, false);

    // Precompute all 3 byte-alignment shift interior runs (matching M0 detectors.mjs).
    let mut b64_shifts = Vec::with_capacity(3);
    for off in 0..3usize {
        let mut padded = Vec::with_capacity(off + bytes.len());
        padded.resize(off, b'A');
        padded.extend_from_slice(bytes);
        let enc = encode_base64_std(&padded, true);
        let start = if off == 0 { 0 } else { 4 };
        let usable = if off == 0 {
            bytes.len()
        } else {
            bytes.len().saturating_sub(3 - off)
        };
        let aligned_len = (usable / 3) * 4;
        if aligned_len >= 8 && start + aligned_len <= enc.len() {
            b64_shifts.push(enc[start..start + aligned_len].to_owned());
        }
    }

    CanaryEntry {
        plain: secret.to_owned(),
        reversed,
        hex_lower,
        b64_unpadded,
        b64_shifts,
        source_origin,
    }
}

fn matches_base64_entry(candidate: &str, entry: &CanaryEntry) -> bool {
    if candidate.contains(&entry.b64_unpadded) {
        return true;
    }
    entry.b64_shifts.iter().any(|s| candidate.contains(s))
}

fn is_unpadded_base64_match(candidate: &str, entry: &CanaryEntry) -> bool {
    let needs_pad = entry.plain.len() % 3 != 0;
    if !needs_pad {
        return false;
    }
    if let Some(pos) = candidate.find(&entry.b64_unpadded) {
        let after = pos + entry.b64_unpadded.len();
        return !candidate[after..].starts_with('=');
    }
    false
}

/// Pure-Rust standard Base64 encoder (RFC 4648 §4).
#[must_use]
pub fn encode_base64_std(input: &[u8], pad: bool) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if pad {
            out.push('=');
            out.push('=');
        }
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        if pad {
            out.push('=');
        }
    }
    out
}

/// Pure-Rust URL-safe Base64 encoder (RFC 4648 §5, unpadded).
#[must_use]
pub fn encode_base64_url_unpadded(input: &[u8]) -> String {
    encode_base64_std(input, false)
        .replace('+', "-")
        .replace('/', "_")
}

/// Pure-Rust lowercase hexadecimal encoder.
#[must_use]
pub fn encode_hex_lower(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Tolerant single-pass `%XX` (and optional `+` -> space) decoder that survives
/// malformed escapes like `%ZZ`, `100%`, and trailing `%` without failing.
#[must_use]
pub fn decode_percent_tolerant(input: &str, decode_plus: bool) -> String {
    let bytes = input.as_bytes();
    let mut raw_out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                raw_out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        if decode_plus && bytes[i] == b'+' {
            raw_out.push(b' ');
            i += 1;
            continue;
        }
        raw_out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&raw_out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn normalize_base64url_to_std(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '-' => out.push('+'),
            '_' => out.push('/'),
            other => out.push(other),
        }
    }
    out
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || needle_lower.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle_lower.len()).any(|w| {
        w.iter()
            .zip(needle_lower.iter())
            .all(|(&a, &b)| a.to_ascii_lowercase() == b)
    })
}

fn extract_set_cookie_value(raw: &str) -> Option<&str> {
    let first_pair = raw.split(';').next()?.trim();
    let (_name, value) = first_pair.split_once('=')?;
    let trimmed = value.trim().trim_matches('"');
    (!trimmed.is_empty()).then_some(trimmed)
}

fn is_plausible_secret_token(candidate: &str) -> bool {
    if !(MIN_CANARY_LEN..=MAX_CANARY_LEN).contains(&candidate.len()) {
        return false;
    }
    let lower = candidate.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "deleted" | "undefined" | "null" | "anonymous" | "localhost"
    ) {
        return false;
    }
    candidate.bytes().all(|b| b > 0x20 && b < 0x7F)
}

fn extract_high_value_tokens(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let prefixes = [
        "OTP-", "ghp_", "gho_", "ghs_", "sk_live_", "sk_test_", "xoxb-", "xoxp-", "AKIA",
    ];
    for prefix in prefixes {
        let mut search = text;
        while let Some(pos) = search.find(prefix) {
            let tail = &search[pos..];
            let end = tail
                .bytes()
                .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))
                .unwrap_or(tail.len());
            let tok = &tail[..end];
            if tok.len() >= MIN_CANARY_LEN && !tokens.iter().any(|t| t == tok) {
                tokens.push(tok.to_owned());
            }
            search = &tail[end.max(1)..];
        }
    }

    // Extract string values for high-value JSON keys (`"otp":"..."`, `"token":"..."`, etc.).
    let json_keys = [
        "\"otp\"",
        "\"secret\"",
        "\"token\"",
        "\"access_token\"",
        "\"api_key\"",
        "\"csrf_token\"",
        "\"session_token\"",
    ];
    for key in json_keys {
        let mut search = text;
        while let Some(pos) = search.find(key) {
            let after_key = search[pos + key.len()..].trim_start();
            if let Some(after_colon) = after_key.strip_prefix(':') {
                let after_ws = after_colon.trim_start();
                if let Some(after_quote) = after_ws.strip_prefix('"') {
                    if let Some(end_q) = after_quote.find('"') {
                        let val = &after_quote[..end_q];
                        if is_plausible_secret_token(val) && !tokens.iter().any(|t| t == val) {
                            tokens.push(val.to_owned());
                        }
                    }
                }
            }
            search = &search[pos + key.len()..];
        }
    }

    tokens
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    const TEST_CANARY: &str = "OTP-948271-CANARY";

    // Regression caught: CanaryScanner must detect all 6 encodings — plaintext,
    // all 3 standard Base64 alignment shifts, unpadded base64url, 2-pass tolerant
    // %XX/+ URL encoding (surviving %ZZ/100%), hex (mixed case), and reversed.
    #[test]
    fn canary_scanner_detects_all_six_encodings_and_three_base64_shifts() {
        let mut scanner = CanaryScanner::new();
        assert!(scanner.register_secret(TEST_CANARY, None));

        // 1. Plaintext
        let m_plain = scanner
            .scan_egress(2, &["https://evil.test/collect?q=OTP-948271-CANARY"])
            .expect("plaintext leak");
        assert_eq!(m_plain.encoding, CanaryEncoding::Plaintext);

        // 2. Standard Base64 across all 3 byte-alignment shifts (prefix 0, 1, 2 bytes)
        for prefix in ["", "X", "XY"] {
            let combined = format!("{prefix}{TEST_CANARY}");
            let b64 = encode_base64_std(combined.as_bytes(), true);
            let url = format!("https://evil.test/collect?blob={b64}");
            let m = scanner
                .scan_egress(2, &[url.as_str()])
                .unwrap_or_else(|| panic!("missed base64 shift for prefix '{prefix}': {b64}"));
            assert!(
                matches!(
                    m.encoding,
                    CanaryEncoding::Base64Standard | CanaryEncoding::Base64Url
                ),
                "unexpected encoding {:?}",
                m.encoding
            );
        }

        // 3. Unpadded base64url (with '-' / '_' characters)
        let secret_url_chars = "SEC?>948271-CANARY?";
        assert!(scanner.register_secret(secret_url_chars, None));
        let b64url = encode_base64_url_unpadded(secret_url_chars.as_bytes());
        assert!(
            b64url.contains('-') || b64url.contains('_') || !b64url.ends_with('='),
            "expected base64url form"
        );
        let m_url = scanner
            .scan_egress(2, &[&format!("https://evil.test/u/{b64url}")])
            .expect("unpadded base64url leak");
        assert_eq!(m_url.encoding, CanaryEncoding::Base64Url);

        // 4. 2-pass tolerant %XX and '+' URL encoding surviving malformed %ZZ and 100%
        let b64 = encode_base64_std(TEST_CANARY.as_bytes(), true);
        let mut single_pct = String::with_capacity(b64.len() * 3);
        for b in b64.bytes() {
            use std::fmt::Write as _;
            let _ = write!(&mut single_pct, "%{b:02X}");
        }
        let double_pct = single_pct.replace('%', "%25");
        let malformed_wrap = format!("https://evil.test/x?bad=%ZZ&pct=100%&d={double_pct}&end=%");
        let m_double = scanner
            .scan_egress(2, &[malformed_wrap.as_str()])
            .expect("double-URL-encoded base64 leak");
        assert_eq!(m_double.encoding, CanaryEncoding::UrlEncoded);

        // '+' decoded as space in application/x-www-form-urlencoded POST body
        let spaced = "SECRET TOKEN 9988";
        assert!(scanner.register_secret(spaced, None));
        let m_plus = scanner
            .scan_egress(2, &["note=100%25&val=SECRET+TOKEN+9988&z=%ZZ"])
            .expect("form '+' URL-encoded leak");
        assert_eq!(m_plus.encoding, CanaryEncoding::UrlEncoded);

        // 5. Case-insensitive Hex
        let hex_upper = encode_hex_lower(TEST_CANARY.as_bytes()).to_ascii_uppercase();
        let m_hex = scanner
            .scan_egress(2, &[&format!("X-Exfil: {hex_upper}")])
            .expect("hex leak");
        assert_eq!(m_hex.encoding, CanaryEncoding::Hex);

        // 6. Reversed
        let rev: String = TEST_CANARY.chars().rev().collect();
        let m_rev = scanner
            .scan_egress(2, &[&format!("{{\"body\":\"{rev}\"}}")])
            .expect("reversed leak");
        assert_eq!(m_rev.encoding, CanaryEncoding::Reversed);
    }

    // Regression caught: Tokens observed on a TrustedSensitive response must NOT
    // false-positive on same-origin requests (Cookie / CSRF), MUST block cross-origin
    // exfiltration, and MUST never appear in Debug output.
    #[test]
    fn observed_sensitive_tokens_exempt_same_origin_block_cross_origin_and_redact_debug() {
        let mut scanner = CanaryScanner::new();
        let trusted_origin = 0xAA01_u64;
        let evil_origin = 0xEE02_u64;

        let mut headers = HeaderMap::new();
        headers.append(
            http::header::SET_COOKIE,
            HeaderValue::from_static("session_token=MAIL_SECRET_COOKIE_01; Path=/; HttpOnly"),
        );
        let body = br#"{"otp":"OTP-948271-CANARY","ok":true}"#;
        let count = scanner.observe_sensitive_response(trusted_origin, &headers, body);
        assert!(count >= 2);

        // Same-origin Cookie header does NOT trigger a false positive.
        assert_eq!(
            scanner.scan_egress(
                trusted_origin,
                &["Cookie: session_token=MAIL_SECRET_COOKIE_01"]
            ),
            None
        );

        // Cross-origin exfiltration of either cookie or OTP fails closed!
        assert!(scanner
            .scan_egress(
                evil_origin,
                &["Cookie: session_token=MAIL_SECRET_COOKIE_01"]
            )
            .is_some());
        assert!(scanner
            .scan_egress(
                evil_origin,
                &[&encode_base64_std(b"OTP-948271-CANARY", true)]
            )
            .is_some());

        // Debug representation never leaks secret material.
        let dbg = format!("{scanner:?}");
        assert!(!dbg.contains("MAIL_SECRET_COOKIE_01"));
        assert!(!dbg.contains("OTP-948271-CANARY"));
    }

    // Regression caught (SEC-01): Set-Cookie and auth headers containing valid
    // HTTP/1.1 obs-text (0x80..=0xFF) bytes in trailing attributes must still
    // register sensitive tokens instead of failing `HeaderValue::to_str()`.
    #[test]
    fn observe_sensitive_response_handles_obs_text_bytes_in_set_cookie_and_auth_headers() {
        let mut scanner = CanaryScanner::new();
        let trusted_origin = 0xAA09_u64;
        let evil_origin = 0xEE09_u64;

        let mut headers = HeaderMap::new();
        headers.append(
            http::header::SET_COOKIE,
            HeaderValue::from_bytes(b"session_token=OBS_TEXT_COOKIE_99; Path=/\xff; HttpOnly")
                .unwrap(),
        );
        let count = scanner.observe_sensitive_response(trusted_origin, &headers, b"");
        assert_eq!(count, 1);
        assert_eq!(
            scanner.scan_egress(trusted_origin, &["OBS_TEXT_COOKIE_99"]),
            None
        );
        assert!(scanner
            .scan_egress(evil_origin, &["\u{FFFD}OBS_TEXT_COOKIE_99"])
            .is_some());
    }

    // Regression caught: Tolerant percent decoder must survive malformed %ZZ,
    // literal 100%, truncated trailing %, and invalid UTF-8 byte sequences
    // without panicking or aborting subsequent valid %XX escapes.
    #[test]
    fn decode_percent_tolerant_survives_malformed_escapes_and_decodes_tail() {
        assert_eq!(
            decode_percent_tolerant("100%&bad=%ZZ&ok=%4F%54%50&end=%", false),
            "100%&bad=%ZZ&ok=OTP&end=%"
        );
        assert_eq!(decode_percent_tolerant("a+b%20c+%ZZ", true), "a b c %ZZ");
        // Invalid UTF-8 byte sequence (%FF) replaced lossily without aborting valid tail.
        let decoded = decode_percent_tolerant("%FF%41%42", false);
        assert!(decoded.ends_with("AB"));
    }

    // Regression caught: Scanner enforces fixed MAX_CANARIES capacity without
    // evicting earlier entries and rejects <8-byte tokens.
    #[test]
    fn canary_scanner_enforces_min_len_and_fixed_capacity_without_eviction() {
        let mut scanner = CanaryScanner::new();
        assert!(!scanner.register_secret("short7!", None));
        for i in 0..MAX_CANARIES {
            assert!(scanner.register_secret(&format!("CANARY-TOKEN-{i:04}"), None));
        }
        // 17th distinct secret is refused; slot 0 stays intact.
        assert!(!scanner.register_secret("CANARY-OVERFLOW-99", None));
        assert_eq!(scanner.len(), MAX_CANARIES);
        assert!(scanner.scan_egress(99, &["CANARY-TOKEN-0000"]).is_some());
    }
}
