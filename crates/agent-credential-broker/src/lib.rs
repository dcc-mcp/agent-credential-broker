//! Local-first, authorization-scoped credential broker contract (Phase 1).
//!
//! Phase 1 is strictly synthetic-only with zero runtime dependencies and no
//! access to real accounts, OS keychains, environment variables, browser
//! sessions, or ambient CLI credentials.
//!
//! No API in this crate returns raw credential material to callers.

#![forbid(unsafe_code)]

pub mod broker;
pub mod synthetic;
pub mod types;

pub use broker::{
    AuditAction, AuditRecord, Broker, BrokerAction, CredentialProvider, CredentialStoreEntry,
    SecretBuffer,
};
pub use synthetic::{SyntheticAction, SyntheticCredentialProvider, SyntheticResult};
pub use types::{
    contains_raw_secret_material, redact_sensitive, AccountId, ActionKind, AuthorizationGrant,
    BrokerRequest, CredentialRef, ErrorCode, GrantId, GrantMetadata, GrantStatus, OutcomeReceipt,
    OutcomeStatus, PurposeId, ReceiptId, SanitizedError, SessionId, TargetId, TenantId,
};
