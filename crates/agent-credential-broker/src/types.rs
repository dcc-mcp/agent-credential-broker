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

const RAW_AUTH_SCHEMES: &[&str] = &["bearer ", "basic "];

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

/// Returns `true` when `input` contains a recognizable raw credential prefix,
/// auth-scheme header value, or JWT-shaped token.
pub fn contains_raw_secret_material(input: &str) -> bool {
    let lower = input.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for idx in 0..bytes.len() {
        if idx > 0 && !is_token_boundary(bytes[idx - 1]) {
            continue;
        }
        let rest = &lower[idx..];
        for scheme in RAW_AUTH_SCHEMES {
            if let Some(after) = rest.strip_prefix(scheme) {
                if after
                    .bytes()
                    .next()
                    .is_some_and(|b| !b.is_ascii_whitespace())
                {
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

/// Scrubs bearer/basic headers, key-value secret assignments, and known raw
/// token prefixes from diagnostic text.
pub fn redact_sensitive(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        let prev_is_boundary = out.as_bytes().last().is_none_or(|&b| is_token_boundary(b));

        if prev_is_boundary {
            if let Some(scheme) = RAW_AUTH_SCHEMES.iter().find(|s| lower.starts_with(*s)) {
                out.push_str(&rest[..scheme.len()]);
                out.push_str("[REDACTED]");
                let after = &rest[scheme.len()..];
                let skip = after
                    .find(|c: char| c.is_whitespace() || matches!(c, '&' | ';' | ',' | '"' | '\''))
                    .unwrap_or(after.len());
                rest = &after[skip..];
                continue;
            }
            if let Some(key) = REDACT_KV_KEYS.iter().find(|k| lower.starts_with(*k)) {
                out.push_str(&rest[..key.len()]);
                out.push_str("[REDACTED]");
                let after = &rest[key.len()..];
                let skip = after
                    .find(|c: char| c.is_whitespace() || matches!(c, '&' | ';' | ',' | '"' | '\''))
                    .unwrap_or(after.len());
                rest = &after[skip..];
                continue;
            }
            if let Some(prefix) = RAW_SECRET_PREFIXES.iter().find(|p| lower.starts_with(*p)) {
                let after = &rest[prefix.len()..];
                let len = after.bytes().take_while(|&b| is_token_char(b)).count();
                if len >= 8 {
                    out.push_str("[REDACTED]");
                    rest = &after[len..];
                    continue;
                }
            }
            if lower.starts_with("eyj") {
                let after = &rest[3..];
                let header_len = after.bytes().take_while(|&b| is_base64url_char(b)).count();
                if header_len >= 8 {
                    let tail = &after[header_len..];
                    if tail.to_ascii_lowercase().starts_with(".eyj") {
                        let jwt_len = 3
                            + header_len
                            + tail
                                .bytes()
                                .take_while(|&b| is_base64url_char(b) || b == b'.')
                                .count();
                        out.push_str("[REDACTED]");
                        rest = &rest[jwt_len..];
                        continue;
                    }
                }
            }
        }

        let ch = rest.chars().next().expect("non-empty slice");
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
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
