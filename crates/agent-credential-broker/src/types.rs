//! Core opaque identifiers, grant types, receipts, and redaction helpers.
//!
//! External envelopes carry only opaque [`CredentialRef`] identifiers and
//! non-secret metadata. Raw secret values are rejected at construction time
//! and scrubbed from diagnostic messages via [`redact_sensitive`].

use std::fmt;

const ALLOWED_REF_PREFIXES: &[&str] = &["vault:", "ref:", "broker:"];

const RAW_SECRET_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "sk-",
    "xoxb-",
    "xoxp-",
    "akia",
];

const RAW_AUTH_SCHEMES: &[&str] = &["bearer", "basic"];

const REDACT_KV_KEYS: &[&str] = &[
    "access_token=",
    "refresh_token=",
    "client_secret=",
    "api_key=",
    "apikey=",
    "token=",
    "secret=",
    "password=",
    "authorization=",
];

fn is_token_boundary(byte: u8) -> bool {
    !(byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

fn is_base64url_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

fn redacted_value_len(after: &str, require_leading_whitespace: bool) -> Option<usize> {
    let trimmed = after.trim_start_matches(|ch: char| ch.is_ascii_whitespace());
    let leading_len = after.len() - trimmed.len();
    if require_leading_whitespace && leading_len == 0 {
        return None;
    }

    let (value, quote_len, closing_quote) = match trimmed.as_bytes().first().copied() {
        Some(b'"') => (&trimmed[1..], 1, Some(b'"')),
        Some(b'\'') => (&trimmed[1..], 1, Some(b'\'')),
        _ => (trimmed, 0, None),
    };
    if value.is_empty() {
        return None;
    }

    let value_len = match closing_quote {
        Some(quote) => value.find(quote as char).unwrap_or(value.len()),
        None => value
            .find(|ch: char| ch.is_whitespace() || matches!(ch, '&' | ';' | ',' | '"' | '\''))
            .unwrap_or(value.len()),
    };
    if value_len == 0 {
        return None;
    }

    let mut consumed = leading_len + quote_len + value_len;
    if closing_quote.is_some() && value.as_bytes().get(value_len) == closing_quote.as_ref() {
        consumed += 1;
    }
    Some(consumed)
}

/// Returns `true` when `input` contains a recognizable raw credential prefix,
/// auth-scheme header value, or JWT-shaped token.
pub fn contains_raw_secret_material(input: &str) -> bool {
    let lower = input.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for (idx, _) in lower.char_indices() {
        if idx > 0 && !is_token_boundary(bytes[idx - 1]) {
            continue;
        }
        let rest = &lower[idx..];
        for scheme in RAW_AUTH_SCHEMES {
            if let Some(after) = rest.strip_prefix(scheme) {
                if redacted_value_len(after, true).is_some() {
                    return true;
                }
            }
        }
        for prefix in RAW_SECRET_PREFIXES {
            if let Some(after) = rest.strip_prefix(prefix) {
                let len = after.bytes().take_while(|&b| is_token_char(b)).count();
                if len >= 8 {
                    return true;
                }
            }
        }
        if let Some(after) = rest.strip_prefix("eyj") {
            let header_len = after.bytes().take_while(|&b| is_base64url_char(b)).count();
            if header_len >= 8 {
                let tail = &after[header_len..];
                if let Some(payload) = tail.strip_prefix(".eyj") {
                    let payload_len = payload
                        .bytes()
                        .take_while(|&b| is_base64url_char(b))
                        .count();
                    if payload_len >= 8 {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Replaces every case-insensitive occurrence of `needle` in `text` with
/// `[REDACTED]` without relying on recognizable secret prefixes. Callers must
/// pass ASCII needles so byte offsets stay on UTF-8 character boundaries.
pub(crate) fn scrub_exact_secret(text: &str, needle: &str) -> String {
    if needle.is_empty() || !needle.is_ascii() || text.len() < needle.len() {
        return text.to_string();
    }
    let lower_text = text.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut offset = 0;
    while let Some(rel) = lower_text[offset..].find(&lower_needle) {
        let start = offset + rel;
        out.push_str(&text[offset..start]);
        out.push_str("[REDACTED]");
        offset = start + needle.len();
    }
    out.push_str(&text[offset..]);
    out
}

/// Scrubs bearer/basic headers, key-value secret assignments, and known raw
/// token prefixes from diagnostic text.
pub fn redact_sensitive(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let mut offset = 0;
    while offset < input.len() {
        let rest = &input[offset..];
        let lower_rest = &lower[offset..];
        let prev_is_boundary = offset == 0 || is_token_boundary(input.as_bytes()[offset - 1]);

        if prev_is_boundary {
            if let Some(scheme) = RAW_AUTH_SCHEMES
                .iter()
                .find(|scheme| lower_rest.starts_with(**scheme))
            {
                let after = &rest[scheme.len()..];
                if let Some(consumed) = redacted_value_len(after, true) {
                    out.push_str(&rest[..scheme.len()]);
                    out.push_str(" [REDACTED]");
                    offset += scheme.len() + consumed;
                    continue;
                }
            }
            if let Some(key) = REDACT_KV_KEYS
                .iter()
                .find(|key| lower_rest.starts_with(**key))
            {
                let after = &rest[key.len()..];
                if let Some(consumed) = redacted_value_len(after, false) {
                    out.push_str(&rest[..key.len()]);
                    out.push_str("[REDACTED]");
                    offset += key.len() + consumed;
                    continue;
                }
            }
            if let Some(prefix) = RAW_SECRET_PREFIXES
                .iter()
                .find(|prefix| lower_rest.starts_with(**prefix))
            {
                let after = &rest[prefix.len()..];
                let len = after.bytes().take_while(|&b| is_token_char(b)).count();
                if len >= 8 {
                    out.push_str("[REDACTED]");
                    offset += prefix.len() + len;
                    continue;
                }
            }
            if let Some(lower_after) = lower_rest.strip_prefix("eyj") {
                let after = &rest[3..];
                let header_len = after.bytes().take_while(|&b| is_base64url_char(b)).count();
                if header_len >= 8 {
                    let tail = &after[header_len..];
                    let lower_tail = &lower_after[header_len..];
                    if lower_tail.starts_with(".eyj") {
                        let jwt_len = 3
                            + header_len
                            + tail
                                .bytes()
                                .take_while(|&b| is_base64url_char(b) || b == b'.')
                                .count();
                        out.push_str("[REDACTED]");
                        offset += jwt_len;
                        continue;
                    }
                }
            }
        }

        let ch = rest.chars().next().expect("non-empty slice");
        out.push(ch);
        offset += ch.len_utf8();
    }
    out
}

macro_rules! id_newtype {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Creates a validated non-empty identifier without raw secret material.
            pub fn new(value: impl Into<String>) -> Result<Self, SanitizedError> {
                let value = value.into();
                let trimmed = value.trim();
                if trimmed.is_empty() || trimmed.len() != value.len() {
                    return Err(SanitizedError::new(
                        ErrorCode::InvalidInput,
                        concat!(stringify!($name), " must be non-empty and trimmed"),
                    ));
                }
                if contains_raw_secret_material(&value) {
                    return Err(SanitizedError::new(
                        ErrorCode::SecretRejected,
                        concat!(stringify!($name), " must not contain raw secret material"),
                    ));
                }
                Ok(Self(value))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

id_newtype!(
    /// Tenant isolation boundary identifier.
    TenantId
);
id_newtype!(
    /// Session isolation boundary identifier.
    SessionId
);
id_newtype!(
    /// Account identifier bound to a grant and credential reference.
    AccountId
);
id_newtype!(
    /// Target resource or endpoint identifier bound to a grant.
    TargetId
);
id_newtype!(
    /// Human-approved purpose identifier bound to a grant.
    PurposeId
);
id_newtype!(
    /// Unique identifier for an authorization grant.
    GrantId
);
id_newtype!(
    /// Unique identifier for an outcome receipt.
    ReceiptId
);

/// Opaque reference to a credential stored inside a trusted boundary.
///
/// Only allowlisted prefixes (`vault:`, `ref:`, `broker:`) are accepted.
/// Ambient `env:` references and raw secret patterns are rejected fail-closed.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialRef(String);

impl CredentialRef {
    /// Validates and constructs an opaque [`CredentialRef`].
    pub fn new(value: impl Into<String>) -> Result<Self, SanitizedError> {
        let value = value.into();
        let trimmed = value.trim();
        if trimmed.is_empty() || trimmed.len() != value.len() {
            return Err(SanitizedError::new(
                ErrorCode::InvalidInput,
                "credential_ref must be non-empty and trimmed",
            ));
        }
        if contains_raw_secret_material(&value) {
            return Err(SanitizedError::new(
                ErrorCode::SecretRejected,
                "credential_ref must not contain raw secret material",
            ));
        }
        let Some(prefix) = ALLOWED_REF_PREFIXES.iter().find(|p| value.starts_with(*p)) else {
            return Err(SanitizedError::new(
                ErrorCode::InvalidInput,
                "credential_ref must start with vault:, ref:, or broker:",
            ));
        };
        let suffix = &value[prefix.len()..];
        if suffix.is_empty()
            || suffix
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/')))
        {
            return Err(SanitizedError::new(
                ErrorCode::InvalidInput,
                "credential_ref identifier contains invalid characters",
            ));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CredentialRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Scoped action class that a grant may authorize or explicitly forbid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActionKind {
    /// Authorized synthetic read operation executed inside the broker boundary.
    ReadResource,
    /// Authorized synthetic write operation executed inside the broker boundary.
    WriteResource,
    /// Permanently unsupported: returning plaintext credentials to a caller.
    PlaintextExport,
    /// Permanently unsupported: injecting secrets into arbitrary shell/exec commands.
    ArbitraryExecInject,
    /// Permanently unsupported: extracting cookies or sessions from a browser.
    BrowserSessionExtract,
}

impl ActionKind {
    /// Returns `true` for operations permanently forbidden by the security policy.
    pub fn is_forbidden(self) -> bool {
        matches!(
            self,
            Self::PlaintextExport | Self::ArbitraryExecInject | Self::BrowserSessionExtract
        )
    }
}

/// Lifecycle state of an authorization grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantStatus {
    Active,
    Expired,
    Revoked,
    Cancelled,
}

/// Purpose/account/target/session-bound authorization grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizationGrant {
    pub grant_id: GrantId,
    pub tenant_id: TenantId,
    pub session_id: SessionId,
    pub account_id: AccountId,
    pub target_id: TargetId,
    pub purpose_id: PurposeId,
    pub action: ActionKind,
    pub credential_ref: CredentialRef,
    pub issued_at_epoch_s: u64,
    pub expires_at_epoch_s: u64,
    pub status: GrantStatus,
}

/// Non-secret metadata view returned to authorized metadata callers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantMetadata {
    pub grant_id: GrantId,
    pub tenant_id: TenantId,
    pub session_id: SessionId,
    pub account_id: AccountId,
    pub target_id: TargetId,
    pub purpose_id: PurposeId,
    pub action: ActionKind,
    pub credential_ref: CredentialRef,
    pub expires_at_epoch_s: u64,
    pub status: GrantStatus,
}

impl From<&AuthorizationGrant> for GrantMetadata {
    fn from(grant: &AuthorizationGrant) -> Self {
        Self {
            grant_id: grant.grant_id.clone(),
            tenant_id: grant.tenant_id.clone(),
            session_id: grant.session_id.clone(),
            account_id: grant.account_id.clone(),
            target_id: grant.target_id.clone(),
            purpose_id: grant.purpose_id.clone(),
            action: grant.action,
            credential_ref: grant.credential_ref.clone(),
            expires_at_epoch_s: grant.expires_at_epoch_s,
            status: grant.status,
        }
    }
}

/// Caller request asking the broker to perform an authorized action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokerRequest {
    pub grant_id: GrantId,
    pub tenant_id: TenantId,
    pub session_id: SessionId,
    pub account_id: AccountId,
    pub target_id: TargetId,
    pub purpose_id: PurposeId,
    pub action: ActionKind,
    pub operation_label: String,
}

/// Non-secret terminal outcome reported to the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeStatus {
    Approved,
    Denied,
    Expired,
    Revoked,
    Cancelled,
    Unsupported,
    Failed,
}

/// Auditable, non-secret receipt produced by the broker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutcomeReceipt {
    pub receipt_id: ReceiptId,
    pub grant_id: GrantId,
    pub tenant_id: TenantId,
    pub session_id: SessionId,
    pub account_id: AccountId,
    pub target_id: TargetId,
    pub purpose_id: PurposeId,
    pub action: ActionKind,
    pub status: OutcomeStatus,
    pub summary: String,
    pub observed_at_epoch_s: u64,
}

/// Typed, non-secret error codes emitted by the broker boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    InvalidInput,
    SecretRejected,
    GrantNotFound,
    TenantMismatch,
    SessionMismatch,
    AccountMismatch,
    TargetMismatch,
    PurposeMismatch,
    ActionDenied,
    Expired,
    Revoked,
    Cancelled,
    Unsupported,
    CredentialNotFound,
    Failed,
}

/// Structured error whose diagnostic text is scrubbed at construction time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanitizedError {
    code: ErrorCode,
    message: String,
}

impl SanitizedError {
    /// Creates a redacted error value.
    pub fn new(code: ErrorCode, message: impl AsRef<str>) -> Self {
        Self {
            code,
            message: redact_sensitive(message.as_ref()),
        }
    }

    pub fn code(&self) -> ErrorCode {
        self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    /// Maps an error code to the matching receipt [`OutcomeStatus`].
    pub fn to_outcome_status(&self) -> OutcomeStatus {
        match self.code {
            ErrorCode::Expired => OutcomeStatus::Expired,
            ErrorCode::Revoked => OutcomeStatus::Revoked,
            ErrorCode::Cancelled => OutcomeStatus::Cancelled,
            ErrorCode::Unsupported => OutcomeStatus::Unsupported,
            ErrorCode::Failed => OutcomeStatus::Failed,
            ErrorCode::InvalidInput
            | ErrorCode::SecretRejected
            | ErrorCode::GrantNotFound
            | ErrorCode::TenantMismatch
            | ErrorCode::SessionMismatch
            | ErrorCode::AccountMismatch
            | ErrorCode::TargetMismatch
            | ErrorCode::PurposeMismatch
            | ErrorCode::ActionDenied
            | ErrorCode::CredentialNotFound => OutcomeStatus::Denied,
        }
    }
}

impl fmt::Display for SanitizedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for SanitizedError {}
