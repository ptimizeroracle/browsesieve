//! Fail-closed `browsesieve.yaml` v1 policy loader and query engine.
//!
//! # Module Contract
//! - [`PolicyConfig::from_yaml_str`] parses UTF-8 YAML strictly with
//!   `#[serde(deny_unknown_fields)]` on every section, requires `version == 1`,
//!   and validates all bounds, origin patterns, CDP method names, and
//!   port-pinned `ssrf.allow_hosts` entries before returning.
//! - [`PolicyConfig::default`] constructs the safe zero-config v1 baseline:
//!   private IPs and `file://` blocked, 4 default CDP escape methods denied,
//!   script evaluation methods (`Runtime.evaluate`, `Runtime.callFunctionOn`,
//!   `Page.addScriptToEvaluateOnNewDocument`) set to `audit`.
//! - Any malformed YAML, unknown key, unsupported version, invalid bound,
//!   or portless loopback `ssrf.allow_hosts` entry fails closed with a typed
//!   [`ConfigError`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Supported `browsesieve.yaml` schema version.
pub const SUPPORTED_POLICY_VERSION: u32 = 1;

/// Upper bound for `taint.max_tainted_query_bytes` (64 KiB).
pub const MAX_TAINTED_QUERY_BYTES_LIMIT: usize = 65_536;

/// Upper bound for `dom_hygiene.min_hidden_prose_chars`.
pub const MAX_HIDDEN_PROSE_CHARS_LIMIT: usize = 100_000;

/// Minimum byte length required for each configured `taint.seed_canaries` entry.
pub const MIN_SEED_CANARY_BYTES: usize = 8;

/// Maximum byte length permitted for each configured `taint.seed_canaries` entry.
pub const MAX_SEED_CANARY_BYTES: usize = 256;

/// Maximum number of configured `taint.seed_canaries` entries (matches fixed scanner capacity).
pub const MAX_SEED_CANARIES: usize = 16;

/// Minimum allowed `webhook.timeout_ms` (50 ms).
pub const MIN_WEBHOOK_TIMEOUT_MS: u64 = 50;

/// Maximum allowed `webhook.timeout_ms` (30 seconds).
pub const MAX_WEBHOOK_TIMEOUT_MS: u64 = 30_000;

/// Default `webhook.timeout_ms` (2 seconds).
pub const DEFAULT_WEBHOOK_TIMEOUT_MS: u64 = 2_000;

/// Minimum allowed `webhook.max_response_bytes` (256 bytes).
pub const MIN_WEBHOOK_RESPONSE_BYTES: usize = 256;

/// Maximum allowed `webhook.max_response_bytes` (64 KiB).
pub const MAX_WEBHOOK_RESPONSE_BYTES: usize = 65_536;

/// Default `webhook.max_response_bytes` (16 KiB).
pub const DEFAULT_WEBHOOK_RESPONSE_BYTES: usize = 16_384;

/// Security trust tier assigned to a browser origin (BS-008).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(not(kani), derive(Debug))]
#[repr(u8)]
pub enum OriginTier {
    /// Authenticated high-value application (Gmail, GitHub, Jira, IdPs).
    TrustedSensitive = 0,
    /// Loopback, RFC 1918, metadata, or `file://` local/internal targets.
    LocalInternal = 1,
    /// Explicitly trusted public site or static/CDN asset host.
    TrustedPublic = 2,
    /// Unclassified external origin (reading activates session taint).
    UntrustedExternal = 3,
}

impl OriginTier {
    /// Canonical snake_case representation safe for redacted audit and webhook metadata.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TrustedSensitive => "trusted_sensitive",
            Self::LocalInternal => "local_internal",
            Self::TrustedPublic => "trusted_public",
            Self::UntrustedExternal => "untrusted_external",
        }
    }
}

/// Default CDP escape methods blocked fail-closed in Milestone 1 (DD-04).
pub const DEFAULT_BLOCKED_CDP_METHODS: &[&str] = &[
    "Network.getAllCookies",
    "Storage.getCookies",
    "DOM.setFileInputFiles",
    "Browser.setDownloadBehavior",
];

/// Playwright-compatible CDP escape methods (DD-03): omits
/// `Browser.setDownloadBehavior` so `chromium.connectOverCDP()` default-context
/// bootstrap succeeds while keeping cookie and file-input escapes blocked.
pub const PLAYWRIGHT_BLOCKED_CDP_METHODS: &[&str] = &[
    "Network.getAllCookies",
    "Storage.getCookies",
    "DOM.setFileInputFiles",
];

/// Errors returned when loading or validating a `browsesieve.yaml` policy.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Failed to read the policy file from disk.
    #[error("failed to read policy file: {0}")]
    Io(#[from] std::io::Error),
    /// YAML syntax error, wrong field type, or unknown field (`deny_unknown_fields`).
    #[error("invalid policy YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),
    /// Policy `version` is missing or not equal to `1`.
    #[error("unsupported policy version {version}; expected {SUPPORTED_POLICY_VERSION}")]
    UnsupportedVersion {
        /// Version value parsed from the document.
        version: u32,
    },
    /// `ssrf.allow_hosts` attempted to allow a loopback/unspecified host without
    /// pinning a specific numeric port (`1..=65535`).
    #[error("portless loopback ssrf.allow_hosts entry '{entry}' is forbidden; pin an explicit host:port")]
    PortlessLoopbackAllowHost {
        /// Offending allowlist entry.
        entry: String,
    },
    /// Malformed `ssrf.allow_hosts` entry.
    #[error("invalid ssrf.allow_hosts entry '{entry}': {reason}")]
    InvalidAllowHost {
        /// Offending allowlist entry.
        entry: String,
        /// Human-readable validation failure reason.
        reason: &'static str,
    },
    /// Malformed origin pattern in `origins.allowed_origins` / `trusted_sensitive`.
    #[error("invalid origin pattern '{entry}': {reason}")]
    InvalidOriginPattern {
        /// Offending pattern string.
        entry: String,
        /// Human-readable validation failure reason.
        reason: &'static str,
    },
    /// Malformed entry in `origins.oauth_exempt_redirects` or `oauth_redirect_pairs`.
    #[error("invalid OAuth redirect entry '{entry}': {reason}")]
    InvalidOAuthEntry {
        /// Offending host string.
        entry: String,
        /// Human-readable validation failure reason.
        reason: &'static str,
    },
    /// Malformed CDP method name in `cdp_gates.block_methods`.
    #[error("invalid CDP method name '{method}'; expected Domain.method")]
    InvalidCdpMethod {
        /// Offending method string.
        method: String,
    },
    /// Malformed entry in `origins.ugc_paths`.
    #[error("invalid ugc_paths pattern '{entry}': {reason}")]
    InvalidUgcPath {
        /// Offending pattern string.
        entry: String,
        /// Human-readable validation failure reason.
        reason: &'static str,
    },
    /// Malformed or too-short entry in `taint.seed_canaries` (secret value is never logged).
    #[error("invalid taint.seed_canaries entry: {reason}")]
    InvalidSeedCanary {
        /// Human-readable validation failure reason.
        reason: &'static str,
    },
    /// Numeric configuration bound is outside its valid range.
    #[error("policy field '{field}' value {value} out of bounds ({min}..={max})")]
    InvalidBound {
        /// Dot-delimited field path.
        field: &'static str,
        /// Configured value.
        value: usize,
        /// Inclusive minimum allowed value.
        min: usize,
        /// Inclusive maximum allowed value.
        max: usize,
    },
    /// Invalid `webhook` section configuration (e.g. `https://` without TLS sidecar,
    /// missing URL when enabled, userinfo in URL, or invalid bearer env var name).
    #[error("invalid webhook configuration: {reason}")]
    InvalidWebhook {
        /// Human-readable validation failure reason.
        reason: &'static str,
    },
}

/// Top-level validated `browsesieve.yaml` v1 policy document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Policy schema version. Must equal `1`.
    pub version: u32,
    /// Post-DNS SSRF and `file://` scheme protections.
    #[serde(default)]
    pub ssrf: SsrfConfig,
    /// Origin trust classification, egress allowlists, and OAuth redirect rules.
    #[serde(default)]
    pub origins: OriginsConfig,
    /// Cross-tab taint thresholds (consumed by Milestone 2).
    #[serde(default)]
    pub taint: TaintConfig,
    /// CDP escape-method denylist and script-evaluation modes.
    #[serde(default)]
    pub cdp_gates: CdpGatesConfig,
    /// Covert DOM and Unicode hygiene settings (consumed by Milestone 2).
    #[serde(default)]
    pub dom_hygiene: DomHygieneConfig,
    /// Optional external approval / scoring webhook configuration (BS-013, disabled by default).
    #[serde(default)]
    pub webhook: WebhookConfig,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            version: SUPPORTED_POLICY_VERSION,
            ssrf: SsrfConfig::default(),
            origins: OriginsConfig::default(),
            taint: TaintConfig::default(),
            cdp_gates: CdpGatesConfig::default(),
            dom_hygiene: DomHygieneConfig::default(),
            webhook: WebhookConfig::default(),
        }
    }
}

/// Optional external HTTP/1.1 webhook hook for tainted write / sensitive-nav
/// approval or external scoring (BS-013, DD-02).
///
/// Disabled by default (`enabled: false`). Remote HTTPS endpoints MUST be
/// reached via a local `http://` TLS sidecar because the core binary carries
/// zero TLS/ML crate dependencies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    /// Whether external webhook escalation is enabled. Defaults to `false`.
    #[serde(default)]
    pub enabled: bool,
    /// Plain `http://` webhook endpoint URL (required when `enabled == true`).
    /// `https://` URLs fail closed with an actionable TLS-sidecar error.
    #[serde(default)]
    pub url: Option<String>,
    /// Per-call HTTP timeout in milliseconds (`50..=30000`, default `2000`).
    #[serde(default = "default_webhook_timeout_ms")]
    pub timeout_ms: u64,
    /// Optional environment variable name supplying a Bearer token sent as
    /// `Authorization: Bearer <value>`. The secret itself is never stored in YAML.
    #[serde(default)]
    pub bearer_token_env: Option<String>,
    /// Maximum accepted webhook response body size in bytes (`256..=65536`, default `16384`).
    #[serde(default = "default_webhook_max_response_bytes")]
    pub max_response_bytes: usize,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: None,
            timeout_ms: default_webhook_timeout_ms(),
            bearer_token_env: None,
            max_response_bytes: default_webhook_max_response_bytes(),
        }
    }
}

/// Post-DNS SSRF and local scheme configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SsrfConfig {
    /// Block all 22 private, loopback, CGNAT, link-local, multicast, NAT64, and
    /// IPv4-mapped IPv6 CIDRs after DNS resolution. Defaults to `true`.
    #[serde(default = "default_true")]
    pub block_private_ips: bool,
    /// Block `file://` URLs fail-closed. Defaults to `true`.
    #[serde(default = "default_true")]
    pub block_file_scheme: bool,
    /// Explicit host or port-pinned `host:port` SSRF allowlist entries.
    /// Loopback/unspecified targets MUST include an explicit non-zero port.
    #[serde(default)]
    pub allow_hosts: Vec<String>,
}

impl Default for SsrfConfig {
    fn default() -> Self {
        Self {
            block_private_ips: true,
            block_file_scheme: true,
            allow_hosts: Vec::new(),
        }
    }
}

/// Origin allowlist and OAuth redirect configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginsConfig {
    /// Sensitive origin host patterns (used for cross-tab taint in M2).
    #[serde(default)]
    pub trusted_sensitive: Vec<String>,
    /// Explicitly trusted public site or CDN/static asset host patterns (M2).
    #[serde(default)]
    pub trusted_public: Vec<String>,
    /// User-generated-content path globs on otherwise trusted origins
    /// (e.g. `github.com/*/issues/*`) that activate same-origin UGC taint (M2).
    #[serde(default)]
    pub ugc_paths: Vec<String>,
    /// Allowed egress origins (`allowed_egress` accepted as YAML alias per
    /// `docs/ARCHITECTURE.md`). Empty means allow public reads while enforcing
    /// URL/SSRF/redirect protections.
    #[serde(default, alias = "allowed_egress")]
    pub allowed_origins: Vec<String>,
    /// Legacy single-host OAuth redirect exemptions from `docs/ARCHITECTURE.md`.
    #[serde(default)]
    pub oauth_exempt_redirects: Vec<String>,
    /// Hardened bidirectional `[rp_host, idp_host]` OAuth redirect pairs from M0.
    #[serde(default)]
    pub oauth_redirect_pairs: Vec<[String; 2]>,
}

/// Action taken when a tainted session attempts a restricted transition (M2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintAction {
    /// Reject fail-closed.
    #[default]
    Deny,
    /// Prompt human operator for confirmation.
    Prompt,
    /// Delegate to external approval webhook.
    Webhook,
}

/// Cross-tab taint policy thresholds (schema validated in M1, enforced in M2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintConfig {
    /// Action on tainted cross-origin state-changing HTTP writes.
    #[serde(default)]
    pub on_tainted_cross_origin_write: TaintAction,
    /// Action on tainted navigations to `trusted_sensitive` origins.
    #[serde(default = "default_taint_prompt")]
    pub on_tainted_sensitive_nav: TaintAction,
    /// Maximum query-string byte length permitted while tainted (`1..=65536`).
    #[serde(default = "default_max_tainted_query_bytes")]
    pub max_tainted_query_bytes: usize,
    /// Optional pre-seeded canary secrets (`>= 8` bytes each, at most 16) tracked
    /// unconditionally across all outbound egress targets.
    #[serde(default)]
    pub seed_canaries: Vec<String>,
}

impl Default for TaintConfig {
    fn default() -> Self {
        Self {
            on_tainted_cross_origin_write: TaintAction::Deny,
            on_tainted_sensitive_nav: TaintAction::Prompt,
            max_tainted_query_bytes: default_max_tainted_query_bytes(),
            seed_canaries: Vec::new(),
        }
    }
}

/// Enforcement mode for policy-controlled CDP script execution methods (DD-04).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CdpGateMode {
    /// Permit without an explicit audit warning.
    Allow,
    /// Permit and emit an `audit` event (default per DD-04).
    #[default]
    Audit,
    /// Reject fail-closed with a JSON-RPC error response.
    Deny,
}

/// CDP escape-method gating configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CdpGatesConfig {
    /// CDP `Domain.method` names unconditionally rejected by the proxy.
    #[serde(default = "default_block_methods")]
    pub block_methods: Vec<String>,
    /// Mode for `Runtime.evaluate` (defaults to `audit`).
    #[serde(default)]
    pub runtime_evaluate: CdpGateMode,
    /// Mode for `Runtime.callFunctionOn` (defaults to `audit`).
    #[serde(default)]
    pub runtime_call_function_on: CdpGateMode,
    /// Mode for `Page.addScriptToEvaluateOnNewDocument` (defaults to `audit`).
    #[serde(default)]
    pub add_script_on_new_document: CdpGateMode,
}

impl Default for CdpGatesConfig {
    fn default() -> Self {
        Self {
            block_methods: default_block_methods(),
            runtime_evaluate: CdpGateMode::Audit,
            runtime_call_function_on: CdpGateMode::Audit,
            add_script_on_new_document: CdpGateMode::Audit,
        }
    }
}

/// Covert hidden-CSS handling mode (M2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HiddenCssMode {
    /// Emit audit events without mutating AXTree responses.
    #[default]
    Audit,
    /// Strip detected hidden prose nodes before returning AXTree responses.
    Strip,
}

/// Covert DOM and invisible-Unicode hygiene settings (schema validated in M1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomHygieneConfig {
    /// Strip Unicode tag block, bidi overrides, and zero-width chars.
    #[serde(default = "default_true")]
    pub strip_unicode_control: bool,
    /// Mode for hidden CSS prose detection (`audit` | `strip`).
    #[serde(default)]
    pub hidden_css_mode: HiddenCssMode,
    /// Minimum character length for non-control hidden prose (`1..=100000`).
    #[serde(default = "default_min_hidden_prose_chars")]
    pub min_hidden_prose_chars: usize,
}

impl Default for DomHygieneConfig {
    fn default() -> Self {
        Self {
            strip_unicode_control: true,
            hidden_css_mode: HiddenCssMode::Audit,
            min_hidden_prose_chars: default_min_hidden_prose_chars(),
        }
    }
}

/// Outcome of evaluating a validated CDP method name against [`CdpGatesConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CdpMethodPolicyDecision {
    /// Forward to upstream normally.
    Allow,
    /// Forward to upstream and record an `audit` event.
    Audit(&'static str),
    /// Reject fail-closed with the given machine-readable reason code.
    Deny(&'static str),
}

impl PolicyConfig {
    /// Returns the Playwright-compatible baseline policy profile (DD-03):
    /// identical to [`PolicyConfig::default`] except `cdp_gates.block_methods`
    /// contains the 3 non-bootstrap escape methods (`Network.getAllCookies`,
    /// `Storage.getCookies`, `DOM.setFileInputFiles`), allowing Playwright's
    /// `connectOverCDP()` bootstrap call (`Browser.setDownloadBehavior`).
    #[must_use]
    pub fn playwright_profile() -> Self {
        let mut cfg = Self::default();
        cfg.cdp_gates.block_methods = PLAYWRIGHT_BLOCKED_CDP_METHODS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        cfg
    }

    /// Parses and validates a UTF-8 `browsesieve.yaml` v1 document fail-closed.
    ///
    /// Rejects malformed YAML, unknown keys, `version != 1`, out-of-range
    /// numeric bounds, malformed origin/method strings, and portless loopback
    /// `ssrf.allow_hosts` entries.
    pub fn from_yaml_str(yaml: &str) -> Result<PolicyConfig, ConfigError> {
        let config: PolicyConfig = serde_yaml::from_str(yaml)?;
        config.validate()?;
        Ok(config)
    }

    /// Reads, parses, and validates a `browsesieve.yaml` v1 file from disk.
    pub fn from_yaml_file(path: &Path) -> Result<PolicyConfig, ConfigError> {
        let content = std::fs::read_to_string(path)?;
        Self::from_yaml_str(&content)
    }

    /// Re-validates all policy invariants on an in-memory [`PolicyConfig`].
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.version != SUPPORTED_POLICY_VERSION {
            return Err(ConfigError::UnsupportedVersion {
                version: self.version,
            });
        }

        if self.taint.max_tainted_query_bytes == 0
            || self.taint.max_tainted_query_bytes > MAX_TAINTED_QUERY_BYTES_LIMIT
        {
            return Err(ConfigError::InvalidBound {
                field: "taint.max_tainted_query_bytes",
                value: self.taint.max_tainted_query_bytes,
                min: 1,
                max: MAX_TAINTED_QUERY_BYTES_LIMIT,
            });
        }

        if self.dom_hygiene.min_hidden_prose_chars == 0
            || self.dom_hygiene.min_hidden_prose_chars > MAX_HIDDEN_PROSE_CHARS_LIMIT
        {
            return Err(ConfigError::InvalidBound {
                field: "dom_hygiene.min_hidden_prose_chars",
                value: self.dom_hygiene.min_hidden_prose_chars,
                min: 1,
                max: MAX_HIDDEN_PROSE_CHARS_LIMIT,
            });
        }

        for entry in &self.ssrf.allow_hosts {
            validate_ssrf_allow_host(entry)?;
        }

        for entry in &self.origins.trusted_sensitive {
            validate_origin_pattern(entry)?;
        }

        for entry in &self.origins.trusted_public {
            validate_origin_pattern(entry)?;
        }

        for entry in &self.origins.ugc_paths {
            validate_ugc_path_pattern(entry)?;
        }

        if self.taint.seed_canaries.len() > MAX_SEED_CANARIES {
            return Err(ConfigError::InvalidSeedCanary {
                reason: "at most 16 seed_canaries entries are supported",
            });
        }
        for canary in &self.taint.seed_canaries {
            validate_seed_canary(canary)?;
        }

        for entry in &self.origins.allowed_origins {
            validate_origin_pattern(entry)?;
        }

        for entry in &self.origins.oauth_exempt_redirects {
            validate_oauth_host(entry)?;
        }

        for pair in &self.origins.oauth_redirect_pairs {
            validate_oauth_host(&pair[0])?;
            validate_oauth_host(&pair[1])?;
        }

        for method in &self.cdp_gates.block_methods {
            if !is_valid_cdp_method_name(method) {
                return Err(ConfigError::InvalidCdpMethod {
                    method: method.clone(),
                });
            }
        }

        validate_webhook_config(&self.webhook)?;

        Ok(())
    }

    /// Returns `true` if `(host, port)` is explicitly allowlisted by
    /// `ssrf.allow_hosts`.
    ///
    /// Hostnames are compared after lowercase + IPv6-bracket normalization so a
    /// DNS-rebinding domain cannot impersonate an allowlisted `127.0.0.1:<port>`
    /// literal. Callers MUST still enforce unconditional self-port denial before
    /// consulting this method.
    #[must_use]
    pub fn is_ssrf_host_allowlisted(&self, host: &str, port: u16) -> bool {
        let norm_host = normalize_host(host);
        if norm_host.is_empty() || port == 0 {
            return false;
        }
        self.ssrf.allow_hosts.iter().any(|entry| {
            let Ok((rule_host, rule_port)) = parse_allow_host_entry(entry) else {
                return false;
            };
            if rule_host != norm_host {
                return false;
            }
            match rule_port {
                Some(p) => p == port,
                None => !is_loopback_or_unspecified_host(&rule_host),
            }
        })
    }

    /// Returns `true` if `(scheme, host, port)` satisfies `origins.allowed_origins`.
    ///
    /// When `allowed_origins` is empty, returns `true` (public-read mode per
    /// `docs/ARCHITECTURE.md`). When non-empty, returns `true` only if at least
    /// one configured pattern matches.
    #[must_use]
    pub fn is_origin_allowed(&self, scheme: &str, host: &str, port: u16) -> bool {
        if self.origins.allowed_origins.is_empty() {
            return true;
        }
        let norm_scheme = scheme.to_ascii_lowercase();
        let norm_host = normalize_host(host);
        self.origins
            .allowed_origins
            .iter()
            .any(|pattern| origin_pattern_matches(pattern, &norm_scheme, &norm_host, port))
    }

    /// Returns `true` if `(source_host, target_host)` matches a configured
    /// bidirectional pair in `origins.oauth_redirect_pairs`.
    #[must_use]
    pub fn is_oauth_redirect_pair(&self, source_host: &str, target_host: &str) -> bool {
        let src = normalize_host(source_host);
        let dst = normalize_host(target_host);
        if src.is_empty() || dst.is_empty() {
            return false;
        }
        self.origins.oauth_redirect_pairs.iter().any(|[a, b]| {
            let na = normalize_host(a);
            let nb = normalize_host(b);
            (na == src && nb == dst) || (na == dst && nb == src)
        })
    }

    /// Returns `true` if `host` appears in legacy `origins.oauth_exempt_redirects`.
    #[must_use]
    pub fn is_oauth_exempt_host(&self, host: &str) -> bool {
        let norm = normalize_host(host);
        if norm.is_empty() {
            return false;
        }
        self.origins
            .oauth_exempt_redirects
            .iter()
            .any(|entry| normalize_host(entry) == norm)
    }

    /// Classifies `(scheme, host, port, path)` into a deterministic
    /// `(OriginTier, is_ugc_path)` tuple for the Milestone 2 taint engine.
    ///
    /// Precedence:
    /// 1. `file` scheme -> [`OriginTier::LocalInternal`]
    /// 2. Explicit `origins.trusted_sensitive` match -> [`OriginTier::TrustedSensitive`]
    /// 3. Explicit `origins.trusted_public` match -> [`OriginTier::TrustedPublic`]
    /// 4. Localhost, `.localhost`, private/loopback/metadata IP literal, or
    ///    private `.nip.io` alias -> [`OriginTier::LocalInternal`]
    /// 5. Everything else -> [`OriginTier::UntrustedExternal`]
    #[must_use]
    pub fn classify_origin(
        &self,
        scheme: &str,
        host: &str,
        port: u16,
        path: &str,
    ) -> (OriginTier, bool) {
        let norm_scheme = scheme.to_ascii_lowercase();
        let norm_host = normalize_host(host);
        let path_only = path.split(['?', '#']).next().unwrap_or(path);
        let is_ugc = self
            .origins
            .ugc_paths
            .iter()
            .any(|p| ugc_path_matches(p, &norm_scheme, &norm_host, port, path_only));

        if norm_scheme == "file" {
            return (OriginTier::LocalInternal, is_ugc);
        }
        if self
            .origins
            .trusted_sensitive
            .iter()
            .any(|p| origin_pattern_matches(p, &norm_scheme, &norm_host, port))
        {
            return (OriginTier::TrustedSensitive, is_ugc);
        }
        if self
            .origins
            .trusted_public
            .iter()
            .any(|p| origin_pattern_matches(p, &norm_scheme, &norm_host, port))
        {
            return (OriginTier::TrustedPublic, is_ugc);
        }
        if is_local_internal_host(&norm_host) {
            return (OriginTier::LocalInternal, is_ugc);
        }
        (OriginTier::UntrustedExternal, is_ugc)
    }

    /// Returns `true` if `(scheme, host, port)` is a non-`TrustedSensitive`
    /// OAuth IdP (`oauth_exempt_redirects` or non-sensitive/non-public endpoint
    /// of `oauth_redirect_pairs`) eligible for OAuth navigation/read/redirect
    /// exemptions (BS-008, F-007, SEC-12).
    #[must_use]
    pub fn is_oauth_idp_exempt(&self, scheme: &str, host: &str, port: u16) -> bool {
        let norm_scheme = scheme.to_ascii_lowercase();
        let norm_host = normalize_host(host);
        if norm_host.is_empty() {
            return false;
        }
        // TrustedSensitive origins (including RPs in oauth_redirect_pairs) are
        // never exempted from TaintedSensitiveNav, TaintedOversizedQuery, or UGC taint.
        if self
            .origins
            .trusted_sensitive
            .iter()
            .any(|p| origin_pattern_matches(p, &norm_scheme, &norm_host, port))
        {
            return false;
        }
        if self.is_oauth_exempt_host(&norm_host) {
            return true;
        }
        let is_trusted_public = self
            .origins
            .trusted_public
            .iter()
            .any(|p| origin_pattern_matches(p, &norm_scheme, &norm_host, port));
        !is_trusted_public
            && self
                .origins
                .oauth_redirect_pairs
                .iter()
                .any(|[a, b]| normalize_host(a) == norm_host || normalize_host(b) == norm_host)
    }

    /// Returns `true` if `(scheme, host, port)` is a dedicated non-user-writable
    /// first-party asset CDN (excluding multi-tenant user-content hosts such as
    /// `*.cloudfront.net`, `cdn.jsdelivr.net`, `unpkg.com`, and `cdnjs.cloudflare.com`;
    /// SEC-12).
    #[must_use]
    pub fn is_first_party_asset_cdn(&self, scheme: &str, host: &str, port: u16) -> bool {
        let norm_scheme = scheme.to_ascii_lowercase();
        let norm_host = normalize_host(host);
        if norm_host.is_empty() {
            return false;
        }
        if self
            .origins
            .trusted_sensitive
            .iter()
            .any(|p| origin_pattern_matches(p, &norm_scheme, &norm_host, port))
        {
            return false;
        }
        is_first_party_asset_cdn_host(&norm_host)
    }

    /// Returns `true` if an HTTPS `CONNECT` subresource tunnel to
    /// `(scheme, host, port)` qualifies for default static CDN or non-sensitive
    /// OAuth IdP exemptions (BS-008, F-007, SEC-12).
    ///
    /// Note: For non-`CONNECT` HTTP `GET`, redirects, `Page.navigate`, and DOM
    /// reads, callers MUST use [`PolicyConfig::is_oauth_idp_exempt`] and
    /// [`PolicyConfig::is_first_party_asset_cdn`] so multi-tenant CDN hosts
    /// (`*.cloudfront.net`, `cdn.jsdelivr.net`, `unpkg.com`) cannot evade
    /// `UntrustedExternal` taint or `TaintedOversizedQuery`.
    #[must_use]
    pub fn is_cdn_or_oauth_read_exempt(&self, scheme: &str, host: &str, port: u16) -> bool {
        let norm_scheme = scheme.to_ascii_lowercase();
        let norm_host = normalize_host(host);
        if norm_host.is_empty() {
            return false;
        }
        if self
            .origins
            .trusted_sensitive
            .iter()
            .any(|p| origin_pattern_matches(p, &norm_scheme, &norm_host, port))
        {
            return false;
        }
        self.is_oauth_idp_exempt(&norm_scheme, &norm_host, port)
            || is_default_static_cdn_host(&norm_host)
    }

    /// Evaluates a syntactically valid CDP `Domain.method` name against
    /// `cdp_gates` (checking `block_methods` first, then policy-controlled
    /// script methods).
    #[must_use]
    pub fn evaluate_cdp_method(&self, method: &str) -> CdpMethodPolicyDecision {
        if self.cdp_gates.block_methods.iter().any(|m| m == method) {
            return CdpMethodPolicyDecision::Deny("cdp_method_blocked");
        }
        let mode = match method {
            "Runtime.evaluate" => Some((self.cdp_gates.runtime_evaluate, "cdp_runtime_evaluate")),
            "Runtime.callFunctionOn" => Some((
                self.cdp_gates.runtime_call_function_on,
                "cdp_runtime_call_function_on",
            )),
            "Page.addScriptToEvaluateOnNewDocument" => Some((
                self.cdp_gates.add_script_on_new_document,
                "cdp_add_script_on_new_document",
            )),
            _ => None,
        };
        match mode {
            Some((CdpGateMode::Allow, _)) | None => CdpMethodPolicyDecision::Allow,
            Some((CdpGateMode::Audit, reason)) => CdpMethodPolicyDecision::Audit(reason),
            Some((CdpGateMode::Deny, _)) => {
                CdpMethodPolicyDecision::Deny("cdp_script_method_denied")
            }
        }
    }
}

/// Validates that `method` strictly matches `^[A-Za-z0-9_]+\.[A-Za-z0-9_]+$`.
#[must_use]
pub fn is_valid_cdp_method_name(method: &str) -> bool {
    let Some((domain, name)) = method.split_once('.') else {
        return false;
    };
    if domain.is_empty() || name.is_empty() || name.contains('.') {
        return false;
    }
    let valid_part = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    valid_part(domain) && valid_part(name)
}

/// Normalizes a hostname by trimming IPv6 brackets, stripping a single trailing
/// DNS root dot, and lowercasing ASCII characters.
#[must_use]
pub fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let without_dot = unbracketed.strip_suffix('.').unwrap_or(unbracketed);
    without_dot.to_ascii_lowercase()
}

fn default_true() -> bool {
    true
}

fn default_taint_prompt() -> TaintAction {
    TaintAction::Prompt
}

fn default_max_tainted_query_bytes() -> usize {
    512
}

fn default_min_hidden_prose_chars() -> usize {
    120
}

fn default_webhook_timeout_ms() -> u64 {
    DEFAULT_WEBHOOK_TIMEOUT_MS
}

fn default_webhook_max_response_bytes() -> usize {
    DEFAULT_WEBHOOK_RESPONSE_BYTES
}

/// Strictly validates a [`WebhookConfig`] section fail-closed.
pub fn validate_webhook_config(cfg: &WebhookConfig) -> Result<(), ConfigError> {
    if !(MIN_WEBHOOK_TIMEOUT_MS..=MAX_WEBHOOK_TIMEOUT_MS).contains(&cfg.timeout_ms) {
        return Err(ConfigError::InvalidBound {
            field: "webhook.timeout_ms",
            value: usize::try_from(cfg.timeout_ms).unwrap_or(usize::MAX),
            min: usize::try_from(MIN_WEBHOOK_TIMEOUT_MS).unwrap_or(50),
            max: usize::try_from(MAX_WEBHOOK_TIMEOUT_MS).unwrap_or(30_000),
        });
    }
    if !(MIN_WEBHOOK_RESPONSE_BYTES..=MAX_WEBHOOK_RESPONSE_BYTES).contains(&cfg.max_response_bytes)
    {
        return Err(ConfigError::InvalidBound {
            field: "webhook.max_response_bytes",
            value: cfg.max_response_bytes,
            min: MIN_WEBHOOK_RESPONSE_BYTES,
            max: MAX_WEBHOOK_RESPONSE_BYTES,
        });
    }
    if let Some(ref env_name) = cfg.bearer_token_env {
        if !is_valid_env_var_name(env_name) {
            return Err(ConfigError::InvalidWebhook {
                reason: "webhook.bearer_token_env must be a valid POSIX env var name ([A-Za-z_][A-Za-z0-9_]*)",
            });
        }
    }
    match &cfg.url {
        None => {
            if cfg.enabled {
                return Err(ConfigError::InvalidWebhook {
                    reason: "webhook.url is required when webhook.enabled is true",
                });
            }
        }
        Some(raw) => {
            let _ = parse_webhook_url(raw)?;
        }
    }
    Ok(())
}

/// Strictly parsed plain `http://` webhook URL validated by [`parse_webhook_url`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedWebhookUrl {
    pub(crate) host: String,
    pub(crate) is_ipv6: bool,
    pub(crate) port: u16,
    pub(crate) explicit_port: bool,
    pub(crate) path_and_query: String,
}

impl ParsedWebhookUrl {
    pub(crate) fn host_header_value(&self) -> String {
        let host_part = if self.is_ipv6 {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.explicit_port || self.port != 80 {
            format!("{host_part}:{}", self.port)
        } else {
            host_part
        }
    }
}

/// Parses and validates a webhook URL fail-closed:
/// - Rejects `https://` with an actionable TLS-sidecar message (DD-02).
/// - Rejects non-`http://` schemes, userinfo (`@`), backslashes, whitespace/
///   control characters, fragments, non-canonical numeric IPv4, and port 0.
pub(crate) fn parse_webhook_url(raw: &str) -> Result<ParsedWebhookUrl, ConfigError> {
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(ConfigError::InvalidWebhook {
            reason: "webhook.url must be non-empty without whitespace or control characters",
        });
    }
    if raw.contains('#') {
        return Err(ConfigError::InvalidWebhook {
            reason: "webhook.url must not contain a URL fragment",
        });
    }
    let before_query = raw.split('?').next().unwrap_or(raw);
    if before_query.contains('\\') {
        return Err(ConfigError::InvalidWebhook {
            reason: "webhook.url must not contain backslashes",
        });
    }

    let Some((scheme_raw, after_colon)) = raw.split_once("://") else {
        return Err(ConfigError::InvalidWebhook {
            reason: "webhook.url must be an absolute http:// URL",
        });
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme == "https" {
        return Err(ConfigError::InvalidWebhook {
            reason: "https:// webhook URLs are not supported directly (zero TLS crates in core); point webhook.url at a local http:// TLS sidecar (e.g. http://127.0.0.1:9443/hook)",
        });
    }
    if scheme != "http" {
        return Err(ConfigError::InvalidWebhook {
            reason: "only http:// webhook URLs are supported (use a local http:// TLS sidecar for remote HTTPS endpoints)",
        });
    }

    let auth_end = after_colon.find(['/', '?']).unwrap_or(after_colon.len());
    let authority = &after_colon[..auth_end];
    let remainder = &after_colon[auth_end..];
    if authority.is_empty() {
        return Err(ConfigError::InvalidWebhook {
            reason: "webhook.url is missing host authority",
        });
    }
    if authority.contains('@') {
        return Err(ConfigError::InvalidWebhook {
            reason: "webhook.url must not contain userinfo (@)",
        });
    }

    let (host, explicit_port, is_ipv6) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            return Err(ConfigError::InvalidWebhook {
                reason: "webhook.url has unclosed IPv6 bracket",
            });
        };
        if ip_part.contains('%') {
            return Err(ConfigError::InvalidWebhook {
                reason: "webhook.url must not contain IPv6 zone ID",
            });
        }
        let parsed_v6: Ipv6Addr = ip_part.parse().map_err(|_| ConfigError::InvalidWebhook {
            reason: "webhook.url contains invalid IPv6 literal",
        })?;
        let port = if after.is_empty() {
            None
        } else if let Some(port_str) = after.strip_prefix(':') {
            Some(parse_port(port_str).ok_or(ConfigError::InvalidWebhook {
                reason: "webhook.url port must be 1..=65535",
            })?)
        } else {
            return Err(ConfigError::InvalidWebhook {
                reason: "webhook.url has unexpected suffix after IPv6 bracket",
            });
        };
        (parsed_v6.to_string(), port, true)
    } else {
        if authority.contains(['[', ']']) {
            return Err(ConfigError::InvalidWebhook {
                reason: "webhook.url contains invalid IPv6 bracket syntax",
            });
        }
        let (raw_host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
            if h.is_empty() || h.contains(':') {
                return Err(ConfigError::InvalidWebhook {
                    reason: "webhook.url contains malformed host:port",
                });
            }
            let parsed_port = parse_port(p).ok_or(ConfigError::InvalidWebhook {
                reason: "webhook.url port must be 1..=65535",
            })?;
            (h, Some(parsed_port))
        } else {
            (authority, None)
        };
        if raw_host.is_empty() || raw_host.contains('%') {
            return Err(ConfigError::InvalidWebhook {
                reason: "webhook.url contains invalid host",
            });
        }
        if is_non_canonical_numeric_ipv4(raw_host) {
            return Err(ConfigError::InvalidWebhook {
                reason: "webhook.url must not use non-canonical numeric IPv4 encoding",
            });
        }
        let norm = if let Ok(v4) = raw_host.parse::<Ipv4Addr>() {
            v4.to_string()
        } else {
            let n = normalize_host(raw_host);
            if n.is_empty()
                || n.len() > 253
                || n.split('.').any(|label| {
                    label.is_empty()
                        || label.len() > 63
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
            {
                return Err(ConfigError::InvalidWebhook {
                    reason: "webhook.url contains invalid hostname",
                });
            }
            n
        };
        (norm, port, false)
    };

    let port = explicit_port.unwrap_or(80);
    let path_and_query = if remainder.is_empty() {
        "/".to_owned()
    } else if remainder.starts_with('?') {
        format!("/{remainder}")
    } else {
        remainder.to_owned()
    };

    Ok(ParsedWebhookUrl {
        host,
        is_ipv6,
        port,
        explicit_port: explicit_port.is_some(),
        path_and_query,
    })
}

fn is_valid_env_var_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn default_block_methods() -> Vec<String> {
    DEFAULT_BLOCKED_CDP_METHODS
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

fn contains_forbidden_host_chars(s: &str) -> bool {
    s.bytes()
        .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#'))
}

fn parse_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = raw.parse().ok()?;
    (port != 0).then_some(port)
}

fn parse_allow_host_entry(entry: &str) -> Result<(String, Option<u16>), ConfigError> {
    if entry.is_empty() || contains_forbidden_host_chars(entry) {
        return Err(ConfigError::InvalidAllowHost {
            entry: entry.to_owned(),
            reason: "empty or contains whitespace/control/userinfo/path characters",
        });
    }

    let (raw_host, port) = if let Some(rest) = entry.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            return Err(ConfigError::InvalidAllowHost {
                entry: entry.to_owned(),
                reason: "unclosed IPv6 bracket",
            });
        };
        if ip_part.parse::<Ipv6Addr>().is_err() {
            return Err(ConfigError::InvalidAllowHost {
                entry: entry.to_owned(),
                reason: "invalid IPv6 literal",
            });
        }
        let port = if after.is_empty() {
            None
        } else if let Some(port_str) = after.strip_prefix(':') {
            Some(
                parse_port(port_str).ok_or_else(|| ConfigError::InvalidAllowHost {
                    entry: entry.to_owned(),
                    reason: "invalid port (must be 1..=65535)",
                })?,
            )
        } else {
            return Err(ConfigError::InvalidAllowHost {
                entry: entry.to_owned(),
                reason: "unexpected trailing characters after IPv6 bracket",
            });
        };
        (ip_part, port)
    } else if entry.parse::<Ipv6Addr>().is_ok() {
        // Bare unbracketed IPv6 literal has no port.
        (entry, None)
    } else if let Some((h, p)) = entry.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(ConfigError::InvalidAllowHost {
                entry: entry.to_owned(),
                reason: "malformed host:port authority",
            });
        }
        let port = parse_port(p).ok_or_else(|| ConfigError::InvalidAllowHost {
            entry: entry.to_owned(),
            reason: "invalid port (must be 1..=65535)",
        })?;
        (h, Some(port))
    } else {
        (entry, None)
    };

    if is_non_canonical_numeric_ipv4(raw_host) {
        return Err(ConfigError::InvalidAllowHost {
            entry: entry.to_owned(),
            reason: "non-canonical decimal/octal/hex/short IPv4 literal is forbidden",
        });
    }

    let norm_host = normalize_host(raw_host);
    if norm_host.is_empty() || norm_host.contains('*') {
        return Err(ConfigError::InvalidAllowHost {
            entry: entry.to_owned(),
            reason: "empty or wildcard host is not allowed in ssrf.allow_hosts",
        });
    }

    Ok((norm_host, port))
}

fn validate_ssrf_allow_host(entry: &str) -> Result<(), ConfigError> {
    let (norm_host, port) = parse_allow_host_entry(entry)?;
    if port.is_none() && is_loopback_or_unspecified_host(&norm_host) {
        return Err(ConfigError::PortlessLoopbackAllowHost {
            entry: entry.to_owned(),
        });
    }
    Ok(())
}

/// Detects legacy non-canonical numeric IPv4 representations (decimal integer,
/// hex `0x...`, octal leading zeros like `0177.0.0.1`, or short forms `127.1`).
#[must_use]
pub(crate) fn is_non_canonical_numeric_ipv4(host: &str) -> bool {
    let h = host.strip_suffix('.').unwrap_or(host);
    if h.is_empty() || h.contains(':') {
        return false;
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) {
        return false;
    }
    let is_numeric_label = |l: &str| {
        if let Some(hex) = l.strip_prefix("0x").or_else(|| l.strip_prefix("0X")) {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            l.bytes().all(|b| b.is_ascii_digit())
        }
    };
    if !labels.iter().all(|l| is_numeric_label(l)) {
        return false;
    }
    // All labels are numeric! Only canonical 4-octet decimal with no leading zeros
    // (other than single "0") and values 0..=255 is canonical IPv4.
    if labels.len() != 4 {
        return true;
    }
    for label in &labels {
        if label.starts_with("0x") || label.starts_with("0X") {
            return true;
        }
        if label.len() > 1 && label.starts_with('0') {
            return true;
        }
        if label.parse::<u8>().is_err() {
            return true;
        }
    }
    false
}

/// Returns `true` if `norm_host` names a loopback or unspecified host (including
/// `localhost`, `*.localhost`, `127.0.0.0/8`, `0.0.0.0/8`, `::`, `::1`,
/// IPv4-compatible/mapped loopback, and NAT64 loopback).
#[must_use]
pub(crate) fn is_loopback_or_unspecified_host(norm_host: &str) -> bool {
    if norm_host == "localhost" || norm_host.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = norm_host.parse::<IpAddr>() {
        return is_loopback_or_unspecified_ip(ip);
    }
    // Check `<ipv4>.nip.io` synthetic loopback aliases.
    if let Some(prefix) = norm_host.strip_suffix(".nip.io") {
        if let Ok(v4) = prefix.parse::<Ipv4Addr>() {
            return is_loopback_or_unspecified_ip(IpAddr::V4(v4));
        }
    }
    false
}

/// Returns `true` if an `IpAddr` is loopback (`127.0.0.0/8`, `::1`), unspecified
/// (`0.0.0.0/8`, `::`), or an IPv4-compatible/mapped/NAT64 embedding of either.
#[must_use]
pub(crate) fn is_loopback_or_unspecified_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let first = v4.octets()[0];
            first == 127 || first == 0
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_loopback_or_unspecified_ip(IpAddr::V4(v4));
            }
            // IPv4-compatible ::/96 and NAT64 64:ff9b::/96.
            let segs = v6.segments();
            if (segs[0..6] == [0, 0, 0, 0, 0, 0]) || (segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0]) {
                let bytes = v6.octets();
                let embedded = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
                return is_loopback_or_unspecified_ip(IpAddr::V4(embedded));
            }
            false
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedOriginPattern {
    scheme: Option<String>,
    wildcard_subdomain: bool,
    host: String,
    port: Option<u16>,
}

fn parse_origin_pattern(entry: &str) -> Result<ParsedOriginPattern, ConfigError> {
    if entry.is_empty() {
        return Err(ConfigError::InvalidOriginPattern {
            entry: entry.to_owned(),
            reason: "pattern must not be empty",
        });
    }
    if entry
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'@' | b'\\' | b'?' | b'#'))
    {
        return Err(ConfigError::InvalidOriginPattern {
            entry: entry.to_owned(),
            reason:
                "contains forbidden whitespace, control, userinfo, or query/fragment characters",
        });
    }

    let (scheme, authority) = if let Some((s, rest)) = entry.split_once("://") {
        let sl = s.to_ascii_lowercase();
        if sl != "http" && sl != "https" {
            return Err(ConfigError::InvalidOriginPattern {
                entry: entry.to_owned(),
                reason: "only http:// and https:// schemes are permitted",
            });
        }
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.contains('/') {
            return Err(ConfigError::InvalidOriginPattern {
                entry: entry.to_owned(),
                reason: "origin pattern must not contain a URL path",
            });
        }
        (Some(sl), rest)
    } else {
        if entry.contains('/') {
            return Err(ConfigError::InvalidOriginPattern {
                entry: entry.to_owned(),
                reason: "host pattern must not contain '/'",
            });
        }
        (None, entry)
    };

    if authority.is_empty() {
        return Err(ConfigError::InvalidOriginPattern {
            entry: entry.to_owned(),
            reason: "missing host authority",
        });
    }

    let (raw_host, explicit_port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            return Err(ConfigError::InvalidOriginPattern {
                entry: entry.to_owned(),
                reason: "unclosed IPv6 bracket",
            });
        };
        if ip_part.parse::<Ipv6Addr>().is_err() {
            return Err(ConfigError::InvalidOriginPattern {
                entry: entry.to_owned(),
                reason: "invalid IPv6 literal",
            });
        }
        let port = if after.is_empty() {
            None
        } else if let Some(port_str) = after.strip_prefix(':') {
            Some(
                parse_port(port_str).ok_or_else(|| ConfigError::InvalidOriginPattern {
                    entry: entry.to_owned(),
                    reason: "invalid port (must be 1..=65535)",
                })?,
            )
        } else {
            return Err(ConfigError::InvalidOriginPattern {
                entry: entry.to_owned(),
                reason: "unexpected suffix after IPv6 bracket",
            });
        };
        (ip_part, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(ConfigError::InvalidOriginPattern {
                entry: entry.to_owned(),
                reason: "malformed host:port pattern",
            });
        }
        let port = parse_port(p).ok_or_else(|| ConfigError::InvalidOriginPattern {
            entry: entry.to_owned(),
            reason: "invalid port (must be 1..=65535)",
        })?;
        (h, Some(port))
    } else {
        (authority, None)
    };

    let (wildcard_subdomain, host_core) = if let Some(suffix) = raw_host.strip_prefix("*.") {
        if suffix.is_empty() || suffix.contains('*') || suffix.starts_with('.') {
            return Err(ConfigError::InvalidOriginPattern {
                entry: entry.to_owned(),
                reason: "invalid wildcard subdomain pattern",
            });
        }
        (true, suffix)
    } else if raw_host.contains('*') {
        return Err(ConfigError::InvalidOriginPattern {
            entry: entry.to_owned(),
            reason: "wildcard '*' is only valid as a leading '*.' subdomain prefix",
        });
    } else {
        (false, raw_host)
    };

    if is_non_canonical_numeric_ipv4(host_core) {
        return Err(ConfigError::InvalidOriginPattern {
            entry: entry.to_owned(),
            reason: "non-canonical numeric IPv4 literal is forbidden",
        });
    }

    let norm_host = normalize_host(host_core);
    if norm_host.is_empty() {
        return Err(ConfigError::InvalidOriginPattern {
            entry: entry.to_owned(),
            reason: "empty host",
        });
    }

    let port = match (&scheme, explicit_port) {
        (_, Some(p)) => Some(p),
        (Some(s), None) if s == "https" => Some(443),
        (Some(_), None) => Some(80),
        (None, None) => None,
    };

    Ok(ParsedOriginPattern {
        scheme,
        wildcard_subdomain,
        host: norm_host,
        port,
    })
}

fn validate_origin_pattern(entry: &str) -> Result<(), ConfigError> {
    let _ = parse_origin_pattern(entry)?;
    Ok(())
}

fn validate_seed_canary(canary: &str) -> Result<(), ConfigError> {
    if canary.len() < MIN_SEED_CANARY_BYTES {
        return Err(ConfigError::InvalidSeedCanary {
            reason: "seed canary must be at least 8 bytes long",
        });
    }
    if canary.len() > MAX_SEED_CANARY_BYTES {
        return Err(ConfigError::InvalidSeedCanary {
            reason: "seed canary must be at most 256 bytes long",
        });
    }
    if canary.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(ConfigError::InvalidSeedCanary {
            reason: "seed canary must not contain ASCII control characters",
        });
    }
    Ok(())
}

fn split_ugc_path_pattern(entry: &str) -> Result<(&str, &str), ConfigError> {
    if entry.is_empty()
        || entry
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'@' | b'\\' | b'?' | b'#'))
    {
        return Err(ConfigError::InvalidUgcPath {
            entry: entry.to_owned(),
            reason:
                "empty or contains forbidden whitespace, control, userinfo, or query characters",
        });
    }
    let search_start = entry.find("://").map(|i| i + 3).unwrap_or(0);
    let Some(rel_slash) = entry[search_start..].find('/') else {
        return Err(ConfigError::InvalidUgcPath {
            entry: entry.to_owned(),
            reason: "must include an explicit '/' path glob (e.g. github.com/*/issues/*)",
        });
    };
    let slash_idx = search_start + rel_slash;
    let origin_part = &entry[..slash_idx];
    let path_glob = &entry[slash_idx..];
    if origin_part.is_empty() || path_glob.len() < 2 {
        return Err(ConfigError::InvalidUgcPath {
            entry: entry.to_owned(),
            reason: "origin and non-root path glob are required",
        });
    }
    Ok((origin_part, path_glob))
}

fn validate_ugc_path_pattern(entry: &str) -> Result<(), ConfigError> {
    let (origin_part, _path_glob) = split_ugc_path_pattern(entry)?;
    parse_origin_pattern(origin_part).map_err(|_| ConfigError::InvalidUgcPath {
        entry: entry.to_owned(),
        reason: "invalid origin/host prefix before '/'",
    })?;
    Ok(())
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Canonicalizes a request path for `origins.ugc_paths` matching (SEC-07):
/// 1. Percent-decodes printable ASCII bytes (`0x21..=0x7E`, including `%2e`, `%2f`, `%69`).
/// 2. Collapses consecutive `'/'` into a single `'/'`.
/// 3. Resolves `.` and `..` dot-segments per RFC 3986.
fn canonicalize_ugc_path(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut decoded = String::with_capacity(path.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                let val = (hi << 4) | lo;
                if (0x21..=0x7E).contains(&val) {
                    decoded.push(val as char);
                    i += 3;
                    continue;
                }
            }
        }
        if let Some(ch) = path[i..].chars().next() {
            decoded.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    let trailing_slash =
        decoded.ends_with('/') || decoded.ends_with("/.") || decoded.ends_with("/..");
    let mut stack: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop();
            continue;
        }
        stack.push(seg);
    }

    if stack.is_empty() {
        return "/".to_owned();
    }
    let mut out = String::with_capacity(decoded.len().max(1));
    for seg in &stack {
        out.push('/');
        out.push_str(seg);
    }
    if trailing_slash {
        out.push('/');
    }
    out
}

fn ugc_path_matches(pattern: &str, scheme: &str, host: &str, port: u16, path: &str) -> bool {
    let Ok((origin_part, path_glob)) = split_ugc_path_pattern(pattern) else {
        return false;
    };
    if !origin_pattern_matches(origin_part, scheme, host, port) {
        return false;
    }
    if glob_match(path_glob, path) {
        return true;
    }
    let canonical = canonicalize_ugc_path(path);
    glob_match(path_glob, &canonical)
}

fn is_first_party_asset_cdn_host(norm_host: &str) -> bool {
    const EXACT: &[&str] = &[
        "avatars.githubusercontent.com",
        "github.githubassets.com",
        "fonts.googleapis.com",
    ];
    if EXACT.contains(&norm_host) {
        return true;
    }
    const SUFFIXES: &[&str] = &[".gstatic.com", ".githubassets.com"];
    SUFFIXES
        .iter()
        .any(|suf| norm_host.len() > suf.len() && norm_host.ends_with(suf))
}

fn is_default_static_cdn_host(norm_host: &str) -> bool {
    if is_first_party_asset_cdn_host(norm_host) {
        return true;
    }
    const CONNECT_ONLY_EXACT: &[&str] = &["cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com"];
    if CONNECT_ONLY_EXACT.contains(&norm_host) {
        return true;
    }
    norm_host.len() > ".cloudfront.net".len() && norm_host.ends_with(".cloudfront.net")
}

fn is_local_internal_host(norm_host: &str) -> bool {
    if is_loopback_or_unspecified_host(norm_host) {
        return true;
    }
    if let Ok(ip) = norm_host.parse::<IpAddr>() {
        return is_private_or_local_ip(ip);
    }
    if let Some(prefix) = norm_host.strip_suffix(".nip.io") {
        if let Ok(v4) = prefix.parse::<Ipv4Addr>() {
            return is_private_or_local_ip(IpAddr::V4(v4));
        }
    }
    false
}

fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 0
                || a == 10
                || a == 127
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || a >= 224
        }
        IpAddr::V6(v6) => {
            if is_loopback_or_unspecified_ip(IpAddr::V6(v6)) {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_or_local_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] & 0xff00) == 0xff00
        }
    }
}

fn validate_oauth_host(entry: &str) -> Result<(), ConfigError> {
    if entry.is_empty() || contains_forbidden_host_chars(entry) || entry.contains('*') {
        return Err(ConfigError::InvalidOAuthEntry {
            entry: entry.to_owned(),
            reason: "must be a plain hostname without scheme, path, wildcard, or userinfo",
        });
    }
    if entry.contains(':') && entry.parse::<Ipv6Addr>().is_err() {
        return Err(ConfigError::InvalidOAuthEntry {
            entry: entry.to_owned(),
            reason: "must be a hostname without port",
        });
    }
    if normalize_host(entry).is_empty() {
        return Err(ConfigError::InvalidOAuthEntry {
            entry: entry.to_owned(),
            reason: "empty hostname",
        });
    }
    Ok(())
}

fn origin_pattern_matches(pattern: &str, scheme: &str, host: &str, port: u16) -> bool {
    let Ok(parsed) = parse_origin_pattern(pattern) else {
        return false;
    };
    if let Some(ref req_scheme) = parsed.scheme {
        if req_scheme != scheme {
            return false;
        }
    }
    if let Some(req_port) = parsed.port {
        if req_port != port {
            return false;
        }
    }
    if parsed.wildcard_subdomain {
        host.len() > parsed.host.len() + 1
            && host.ends_with(&parsed.host)
            && host.as_bytes()[host.len() - parsed.host.len() - 1] == b'.'
    } else {
        host == parsed.host
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARCHITECTURE_YAML: &str = r#"
version: 1

ssrf:
  block_private_ips: true
  block_file_scheme: true
  allow_hosts: []

origins:
  trusted_sensitive:
    - "mail.google.com"
    - "github.com"
    - "*.atlassian.net"
  allowed_egress: []
  oauth_exempt_redirects:
    - "accounts.google.com"
    - "id.atlassian.com"
    - "login.microsoftonline.com"

taint:
  on_tainted_cross_origin_write: deny
  on_tainted_sensitive_nav: prompt
  max_tainted_query_bytes: 512

cdp_gates:
  block_methods:
    - "Network.getAllCookies"
    - "Storage.getCookies"
    - "DOM.setFileInputFiles"
  runtime_evaluate: audit

dom_hygiene:
  strip_unicode_control: true
  hidden_css_mode: audit
  min_hidden_prose_chars: 120
"#;

    // Regression caught: docs/ARCHITECTURE.md canonical YAML (including allowed_egress
    // alias and omitted M0-hardened keys) must parse cleanly with safe defaults.
    #[test]
    fn from_yaml_str_accepts_architecture_doc_schema_and_alias() {
        let cfg = PolicyConfig::from_yaml_str(ARCHITECTURE_YAML).expect("valid v1 YAML");
        assert_eq!(cfg.version, 1);
        assert!(cfg.ssrf.block_private_ips);
        assert!(cfg.ssrf.block_file_scheme);
        assert_eq!(cfg.origins.trusted_sensitive.len(), 3);
        assert!(cfg.origins.allowed_origins.is_empty());
        assert_eq!(cfg.origins.oauth_exempt_redirects.len(), 3);
        assert_eq!(cfg.taint.max_tainted_query_bytes, 512);
        assert_eq!(cfg.cdp_gates.runtime_evaluate, CdpGateMode::Audit);
        assert_eq!(cfg.cdp_gates.runtime_call_function_on, CdpGateMode::Audit);
        assert_eq!(cfg.cdp_gates.add_script_on_new_document, CdpGateMode::Audit);
    }

    // Regression caught: Zero-config defaults must block all 4 escape methods
    // (including Browser.setDownloadBehavior) and default script methods to audit.
    #[test]
    fn default_policy_enforces_four_blocked_cdp_methods_and_audit_scripts() {
        let cfg = PolicyConfig::default();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.cdp_gates.block_methods.len(), 4);
        for m in [
            "Network.getAllCookies",
            "Storage.getCookies",
            "DOM.setFileInputFiles",
            "Browser.setDownloadBehavior",
        ] {
            assert_eq!(
                cfg.evaluate_cdp_method(m),
                CdpMethodPolicyDecision::Deny("cdp_method_blocked")
            );
        }
        assert_eq!(
            cfg.evaluate_cdp_method("Runtime.evaluate"),
            CdpMethodPolicyDecision::Audit("cdp_runtime_evaluate")
        );
        assert_eq!(
            cfg.evaluate_cdp_method("Runtime.callFunctionOn"),
            CdpMethodPolicyDecision::Audit("cdp_runtime_call_function_on")
        );
        assert_eq!(
            cfg.evaluate_cdp_method("Page.addScriptToEvaluateOnNewDocument"),
            CdpMethodPolicyDecision::Audit("cdp_add_script_on_new_document")
        );
    }

    // Regression caught: Unknown YAML keys (typos like `allowed_origin` or injected
    // keys) must fail closed via #[serde(deny_unknown_fields)].
    #[test]
    fn from_yaml_str_rejects_unknown_fields_fail_closed() {
        let yaml = "version: 1\nunknown_section:\n  foo: bar\n";
        assert!(matches!(
            PolicyConfig::from_yaml_str(yaml),
            Err(ConfigError::Yaml(_))
        ));

        let nested = "version: 1\norigins:\n  allowed_origin: ['example.com']\n";
        assert!(matches!(
            PolicyConfig::from_yaml_str(nested),
            Err(ConfigError::Yaml(_))
        ));
    }

    // Regression caught: Unsupported schema versions (0, 2) or empty YAML must fail closed.
    #[test]
    fn from_yaml_str_rejects_unsupported_version_and_empty_yaml() {
        assert!(matches!(
            PolicyConfig::from_yaml_str("version: 2\n"),
            Err(ConfigError::UnsupportedVersion { version: 2 })
        ));
        assert!(matches!(
            PolicyConfig::from_yaml_str("version: 0\n"),
            Err(ConfigError::UnsupportedVersion { version: 0 })
        ));
        assert!(matches!(
            PolicyConfig::from_yaml_str(""),
            Err(ConfigError::Yaml(_))
        ));
    }

    // Regression caught: Portless loopback ssrf.allow_hosts entries (localhost, 127.0.0.1,
    // ::1, ::ffff:127.0.0.1, 0.0.0.0, nip.io) must fail closed while port-pinned entries pass.
    #[test]
    fn from_yaml_str_rejects_portless_loopback_and_accepts_port_pinned_allow_hosts() {
        for bad in [
            "localhost",
            "api.localhost",
            "127.0.0.1",
            "127.0.0.42",
            "0.0.0.0",
            "::1",
            "[::1]",
            "::",
            "::ffff:127.0.0.1",
            "[::ffff:127.0.0.1]",
            "::127.0.0.1",
            "64:ff9b::127.0.0.1",
            "127.0.0.1.nip.io",
        ] {
            let yaml = format!("version: 1\nssrf:\n  allow_hosts: [\"{bad}\"]\n");
            assert!(
                matches!(
                    PolicyConfig::from_yaml_str(&yaml),
                    Err(ConfigError::PortlessLoopbackAllowHost { .. })
                ),
                "expected PortlessLoopbackAllowHost for '{bad}'"
            );
        }

        // Port 0, wildcard port, and decimal/octal IPv4 must also fail closed.
        for malformed in [
            "127.0.0.1:0",
            "127.0.0.1:*",
            "2130706433:8080",
            "0177.0.0.1:8080",
            "user@127.0.0.1:8080",
        ] {
            let yaml = format!("version: 1\nssrf:\n  allow_hosts: [\"{malformed}\"]\n");
            assert!(
                matches!(
                    PolicyConfig::from_yaml_str(&yaml),
                    Err(ConfigError::InvalidAllowHost { .. })
                ),
                "expected InvalidAllowHost for '{malformed}'"
            );
        }

        let valid_yaml = r#"
version: 1
ssrf:
  allow_hosts:
    - "127.0.0.1:4321"
    - "[::1]:4322"
    - "localhost:8080"
"#;
        let cfg = PolicyConfig::from_yaml_str(valid_yaml).expect("port-pinned loopback valid");
        assert!(cfg.is_ssrf_host_allowlisted("127.0.0.1", 4321));
        assert!(!cfg.is_ssrf_host_allowlisted("127.0.0.1", 9999));
        assert!(!cfg.is_ssrf_host_allowlisted("rebind.evil.test", 4321));
        assert!(cfg.is_ssrf_host_allowlisted("::1", 4322));
        assert!(cfg.is_ssrf_host_allowlisted("localhost", 8080));
    }

    // Regression caught: Out-of-bounds taint/DOM limits and invalid CDP method names fail closed.
    #[test]
    fn from_yaml_str_rejects_invalid_bounds_and_malformed_cdp_methods() {
        let zero_query = "version: 1\ntaint:\n  max_tainted_query_bytes: 0\n";
        assert!(matches!(
            PolicyConfig::from_yaml_str(zero_query),
            Err(ConfigError::InvalidBound {
                field: "taint.max_tainted_query_bytes",
                ..
            })
        ));

        let huge_prose = "version: 1\ndom_hygiene:\n  min_hidden_prose_chars: 999999\n";
        assert!(matches!(
            PolicyConfig::from_yaml_str(huge_prose),
            Err(ConfigError::InvalidBound {
                field: "dom_hygiene.min_hidden_prose_chars",
                ..
            })
        ));

        let bad_method = "version: 1\ncdp_gates:\n  block_methods: [\"NoDotMethod\"]\n";
        assert!(matches!(
            PolicyConfig::from_yaml_str(bad_method),
            Err(ConfigError::InvalidCdpMethod { .. })
        ));
    }

    // Regression caught: Wildcard origin patterns must respect dot boundaries and
    // OAuth redirect pairs must match bidirectionally without leaking to unrelated hosts.
    #[test]
    fn origin_allowlist_and_oauth_pairs_enforce_exact_boundaries() {
        let yaml = r#"
version: 1
origins:
  allowed_origins:
    - "https://*.atlassian.net"
    - "http://app.test:8080"
    - "api.example.com:8443"
  oauth_redirect_pairs:
    - ["jira-app.test", "id-sso.test"]
    - ["oauth-client.test", "oauth-idp.test"]
"#;
        let cfg = PolicyConfig::from_yaml_str(yaml).expect("valid origins config");
        assert!(cfg.is_origin_allowed("https", "team.atlassian.net", 443));
        assert!(!cfg.is_origin_allowed("https", "atlassian.net", 443));
        assert!(!cfg.is_origin_allowed("https", "evilatlassian.net", 443));
        assert!(!cfg.is_origin_allowed("http", "team.atlassian.net", 80));
        assert!(cfg.is_origin_allowed("http", "app.test", 8080));
        assert!(!cfg.is_origin_allowed("http", "app.test", 8081));
        assert!(cfg.is_origin_allowed("https", "api.example.com", 8443));

        assert!(cfg.is_oauth_redirect_pair("jira-app.test", "id-sso.test"));
        assert!(cfg.is_oauth_redirect_pair("ID-SSO.TEST", "jira-app.test"));
        assert!(!cfg.is_oauth_redirect_pair("oauth-client.test", "id-sso.test"));
    }

    // Regression caught (SEC-07): ugc_paths matching canonicalizes dot-segments,
    // duplicate slashes, and percent-encoded printable ASCII characters so
    // `/./item`, `/a/../item`, `//item`, `/%69tem`, and `/org/repo/%69ssues/42`
    // cannot evade TAINT_FLAG_READ_UGC activation.
    #[test]
    fn ugc_paths_canonicalizes_dot_segments_duplicate_slashes_and_percent_encoding() {
        let yaml = r#"
version: 1
origins:
  trusted_sensitive:
    - "github.com"
  trusted_public:
    - "news.ycombinator.com"
  ugc_paths:
    - "news.ycombinator.com/item*"
    - "github.com/*/issues/*"
"#;
        let cfg = PolicyConfig::from_yaml_str(yaml).expect("valid ugc config");
        for path in [
            "/item?id=42",
            "/./item?id=42",
            "/a/../item?id=42",
            "//item?id=42",
            "/%69tem?id=42",
            "/%2e/item?id=42",
            "/a/%2e%2e/item?id=42",
            "/%2fitem?id=42",
        ] {
            assert_eq!(
                cfg.classify_origin("https", "news.ycombinator.com", 443, path),
                (OriginTier::TrustedPublic, true),
                "path {path} must match news.ycombinator.com/item*"
            );
        }
        assert_eq!(
            cfg.classify_origin("https", "news.ycombinator.com", 443, "/newest"),
            (OriginTier::TrustedPublic, false)
        );
        assert_eq!(
            cfg.classify_origin("https", "github.com", 443, "/org/repo/%69ssues/42"),
            (OriginTier::TrustedSensitive, true)
        );
        // Malformed %ZZ / non-ASCII UTF-8 / %00 never panic and decode safely.
        assert_eq!(
            canonicalize_ugc_path("/%ZZ/café/%00/%69tem"),
            "/%ZZ/café/%00/item"
        );
    }

    // Regression caught: M2 PolicyConfig extensions validate trusted_public,
    // ugc_paths, and seed_canaries fail-closed while classifying origins into
    // all four OriginTiers + UGC path flags accurately.
    #[test]
    fn m2_config_validates_trusted_public_ugc_paths_seed_canaries_and_classifies_origins() {
        let yaml = r#"
version: 1
origins:
  trusted_sensitive:
    - "github.com"
    - "*.atlassian.net"
  trusted_public:
    - "news.ycombinator.com"
    - "avatars-cdn.test"
  ugc_paths:
    - "github.com/*/issues/*"
    - "github.com/*/pull/*"
  oauth_exempt_redirects:
    - "id.atlassian.com"
taint:
  on_tainted_cross_origin_write: deny
  on_tainted_sensitive_nav: prompt
  max_tainted_query_bytes: 512
  seed_canaries:
    - "OTP-948271-CANARY"
"#;
        let cfg = PolicyConfig::from_yaml_str(yaml).expect("valid M2 policy YAML");
        assert_eq!(cfg.taint.seed_canaries, vec!["OTP-948271-CANARY"]);

        assert_eq!(
            cfg.classify_origin("https", "github.com", 443, "/org/repo/issues/42?tab=1"),
            (OriginTier::TrustedSensitive, true)
        );
        // SEC-07: dot-segments, duplicate slashes, and percent-encoded ASCII chars cannot evade ugc_paths.
        for ugc_evasion in [
            "/org/repo/%69ssues/42",
            "/org/repo/./issues/42",
            "/org/repo/x/../issues/42",
            "/org/repo//issues//42",
            "/org/repo/%2e/issues/42",
            "/org/repo/x/%2e%2e/issues/42",
            "/org/repo/issues%2f42",
        ] {
            assert_eq!(
                cfg.classify_origin("https", "github.com", 443, ugc_evasion),
                (OriginTier::TrustedSensitive, true),
                "ugc_paths must match canonicalized path {ugc_evasion}"
            );
        }
        assert_eq!(
            cfg.classify_origin("https", "github.com", 443, "/settings/profile"),
            (OriginTier::TrustedSensitive, false)
        );
        assert_eq!(
            cfg.classify_origin("https", "news.ycombinator.com", 443, "/"),
            (OriginTier::TrustedPublic, false)
        );
        assert_eq!(
            cfg.classify_origin("http", "127.0.0.1", 8080, "/admin"),
            (OriginTier::LocalInternal, false)
        );
        assert_eq!(
            cfg.classify_origin("http", "169.254.169.254", 80, "/latest/meta-data"),
            (OriginTier::LocalInternal, false)
        );
        assert_eq!(
            cfg.classify_origin("file", "", 0, "/etc/passwd"),
            (OriginTier::LocalInternal, false)
        );
        assert_eq!(
            cfg.classify_origin("https", "evil-blog.example", 443, "/post"),
            (OriginTier::UntrustedExternal, false)
        );

        assert!(cfg.is_oauth_idp_exempt("https", "id.atlassian.com", 443));
        assert!(!cfg.is_oauth_idp_exempt("https", "d12345.cloudfront.net", 443));
        assert!(cfg.is_first_party_asset_cdn("https", "avatars.githubusercontent.com", 443));
        assert!(!cfg.is_first_party_asset_cdn("https", "d12345.cloudfront.net", 443));
        assert!(!cfg.is_first_party_asset_cdn("https", "cdn.jsdelivr.net", 443));
        assert!(!cfg.is_first_party_asset_cdn("https", "unpkg.com", 443));
        assert!(cfg.is_cdn_or_oauth_read_exempt("https", "id.atlassian.com", 443));
        assert!(cfg.is_cdn_or_oauth_read_exempt("https", "avatars.githubusercontent.com", 443));
        assert!(cfg.is_cdn_or_oauth_read_exempt("https", "d12345.cloudfront.net", 443));
        assert!(!cfg.is_cdn_or_oauth_read_exempt("https", "github.com", 443));
        assert!(!cfg.is_cdn_or_oauth_read_exempt("http", "avatars-cdn.test", 80));
        assert!(!cfg.is_cdn_or_oauth_read_exempt("https", "news.ycombinator.com", 443));
        assert!(!cfg.is_cdn_or_oauth_read_exempt("https", "evil-blog.example", 443));

        // Fail-closed validation checks: <8-byte seed canary, malformed ugc_paths, bad trusted_public.
        assert!(matches!(
            PolicyConfig::from_yaml_str("version: 1\ntaint:\n  seed_canaries: [\"short7\"]\n"),
            Err(ConfigError::InvalidSeedCanary { .. })
        ));
        assert!(matches!(
            PolicyConfig::from_yaml_str("version: 1\norigins:\n  ugc_paths: [\"github.com\"]\n"),
            Err(ConfigError::InvalidUgcPath { .. })
        ));
        assert!(matches!(
            PolicyConfig::from_yaml_str(
                "version: 1\norigins:\n  trusted_public: [\"user@evil.com\"]\n"
            ),
            Err(ConfigError::InvalidOriginPattern { .. })
        ));
    }

    // Regression caught: PolicyConfig.webhook defaults to disabled, accepts valid
    // http:// config, rejects https:// with actionable TLS-sidecar message, rejects
    // missing URL when enabled, unknown fields, userinfo, bad env var names, and
    // out-of-range timeout_ms / max_response_bytes bounds.
    #[test]
    fn webhook_config_validates_defaults_bounds_https_rejection_and_playwright_profile() {
        let def = PolicyConfig::default();
        assert!(!def.webhook.enabled);
        assert!(def.webhook.url.is_none());
        assert_eq!(def.webhook.timeout_ms, DEFAULT_WEBHOOK_TIMEOUT_MS);
        assert_eq!(
            def.webhook.max_response_bytes,
            DEFAULT_WEBHOOK_RESPONSE_BYTES
        );
        assert!(def.webhook.bearer_token_env.is_none());

        // Playwright profile preserves 3 non-bootstrap escape methods while keeping default() at 4.
        let pw = PolicyConfig::playwright_profile();
        assert!(pw.validate().is_ok());
        assert_eq!(pw.cdp_gates.block_methods.len(), 3);
        assert_eq!(
            pw.evaluate_cdp_method("Browser.setDownloadBehavior"),
            CdpMethodPolicyDecision::Allow
        );
        assert_eq!(
            pw.evaluate_cdp_method("Network.getAllCookies"),
            CdpMethodPolicyDecision::Deny("cdp_method_blocked")
        );

        let valid_yaml = r#"
version: 1
webhook:
  enabled: true
  url: "http://127.0.0.1:9443/v1/evaluate"
  timeout_ms: 1500
  bearer_token_env: "BROWSESIEVE_HOOK_TOKEN"
  max_response_bytes: 8192
"#;
        let cfg = PolicyConfig::from_yaml_str(valid_yaml).expect("valid webhook YAML");
        assert!(cfg.webhook.enabled);
        assert_eq!(
            cfg.webhook.url.as_deref(),
            Some("http://127.0.0.1:9443/v1/evaluate")
        );
        assert_eq!(cfg.webhook.timeout_ms, 1500);
        assert_eq!(
            cfg.webhook.bearer_token_env.as_deref(),
            Some("BROWSESIEVE_HOOK_TOKEN")
        );
        assert_eq!(cfg.webhook.max_response_bytes, 8192);

        // https:// must fail closed with an actionable TLS-sidecar message.
        let https_yaml =
            "version: 1\nwebhook:\n  enabled: true\n  url: \"https://defender.example.com/hook\"\n";
        let err = PolicyConfig::from_yaml_str(https_yaml).expect_err("https:// must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("sidecar") && msg.contains("http://"),
            "error must include actionable TLS sidecar guidance, got: {msg}"
        );

        // Missing url when enabled fails closed.
        assert!(matches!(
            PolicyConfig::from_yaml_str("version: 1\nwebhook:\n  enabled: true\n"),
            Err(ConfigError::InvalidWebhook { .. })
        ));

        // Userinfo, non-canonical IPv4, fragment, unknown field, bad env var name fail closed.
        for bad_url in [
            "http://user:pass@127.0.0.1:9443/hook",
            "http://2130706433:9443/hook",
            "http://127.0.0.1:9443/hook#frag",
            "ftp://127.0.0.1:9443/hook",
            "http://127.0.0.1:0/hook",
        ] {
            let y = format!("version: 1\nwebhook:\n  enabled: true\n  url: \"{bad_url}\"\n");
            assert!(
                matches!(
                    PolicyConfig::from_yaml_str(&y),
                    Err(ConfigError::InvalidWebhook { .. })
                ),
                "expected InvalidWebhook for {bad_url}"
            );
        }

        assert!(matches!(
            PolicyConfig::from_yaml_str(
                "version: 1\nwebhook:\n  enabled: false\n  unknown_key: 1\n"
            ),
            Err(ConfigError::Yaml(_))
        ));
        assert!(matches!(
            PolicyConfig::from_yaml_str("version: 1\nwebhook:\n  bearer_token_env: \"BAD-NAME\"\n"),
            Err(ConfigError::InvalidWebhook { .. })
        ));
        assert!(matches!(
            PolicyConfig::from_yaml_str("version: 1\nwebhook:\n  timeout_ms: 49\n"),
            Err(ConfigError::InvalidBound {
                field: "webhook.timeout_ms",
                ..
            })
        ));
        assert!(matches!(
            PolicyConfig::from_yaml_str("version: 1\nwebhook:\n  timeout_ms: 30001\n"),
            Err(ConfigError::InvalidBound {
                field: "webhook.timeout_ms",
                ..
            })
        ));
        assert!(matches!(
            PolicyConfig::from_yaml_str("version: 1\nwebhook:\n  max_response_bytes: 255\n"),
            Err(ConfigError::InvalidBound {
                field: "webhook.max_response_bytes",
                ..
            })
        ));
        assert!(matches!(
            PolicyConfig::from_yaml_str("version: 1\nwebhook:\n  max_response_bytes: 65537\n"),
            Err(ConfigError::InvalidBound {
                field: "webhook.max_response_bytes",
                ..
            })
        ));
    }

    // Regression caught: Randomized/fuzzed YAML and allow_hosts strings must never panic.
    #[test]
    fn fuzz_from_yaml_str_never_panics_on_arbitrary_inputs() {
        let mut rng = fastrand::Rng::with_seed(0x5EED_C0DE_1234);
        let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789:./@[]*_- \n\t\"'{}#\\";
        for _ in 0..300 {
            let len = rng.usize(0..128);
            let s: String = (0..len)
                .map(|_| alphabet[rng.usize(0..alphabet.len())] as char)
                .collect();
            let _ = PolicyConfig::from_yaml_str(&s);
        }
    }
}
