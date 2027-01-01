//! Trusted broker admission boundary, grant store, and non-secret audit trail.
//!
//! Credentials are resolved and consumed strictly inside [`Broker::execute`].
//! No method returns secret bytes to the caller.

use std::collections::BTreeMap;
use std::fmt;

use crate::types::{
    redact_sensitive, scrub_exact_secret, AccountId, AuthorizationGrant, BrokerRequest,
    CredentialRef, ErrorCode, GrantId, GrantMetadata, GrantStatus, OutcomeReceipt, OutcomeStatus,
    ReceiptId, SanitizedError, SessionId, TargetId, TenantId,
};

/// Opaque in-memory wrapper for a secret held exclusively inside the trusted boundary.
///
/// Phase 1 does not claim cryptographic memory zeroization in safe Rust;
/// audited memory zeroization (e.g., `zeroize`) is a Phase 2 prerequisite for
/// real credentials.
pub struct SecretBuffer {
    bytes: Vec<u8>,
}

impl SecretBuffer {
    /// Creates a new buffer from synthetic bytes for boundary-internal use.
    pub fn from_synthetic_bytes(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Borrows the secret bytes inside a trusted boundary action.
    pub fn expose_for_action(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the byte length without disclosing contents.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` when the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for SecretBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SecretBuffer {
    fn drop(&mut self) {
        self.bytes.fill(0);
    }
}

/// Internal entry used by a [`CredentialProvider`] implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialStoreEntry {
    pub tenant_id: TenantId,
    pub account_id: AccountId,
    pub credential_ref: CredentialRef,
}

/// Provider abstraction that consumes a secret strictly inside a closure.
///
/// Implementations must never fall back to environment variables, CLI logins,
/// or another tenant/account when a reference is missing or revoked.
pub trait CredentialProvider {
    /// Resolves `credential_ref` scoped to exact `(tenant_id, account_id)` and
    /// invokes `f` inside the trusted boundary without returning raw secret data.
    fn with_secret<R>(
        &self,
        tenant_id: &TenantId,
        account_id: &AccountId,
        credential_ref: &CredentialRef,
        f: impl FnOnce(&SecretBuffer) -> Result<R, SanitizedError>,
    ) -> Result<R, SanitizedError>;
}

/// Boundary-internal action executed with scoped secret access.
///
/// The returned `String` summary is scrubbed via [`redact_sensitive`] before
/// being placed in an [`OutcomeReceipt`].
pub trait BrokerAction {
    fn perform(
        &self,
        request: &BrokerRequest,
        secret: &SecretBuffer,
    ) -> Result<String, SanitizedError>;
}

/// Category of non-secret event stored in the broker audit log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditAction {
    GrantIssued,
    GrantRevoked,
    SessionCancelled,
    BrokerRestarted,
    ExecuteApproved,
    ExecuteDenied,
}

/// Non-secret audit trail record produced by the broker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditRecord {
    pub sequence: u64,
    pub action: AuditAction,
    pub tenant_id: Option<TenantId>,
    pub session_id: Option<SessionId>,
    pub grant_id: Option<GrantId>,
    pub target_id: Option<TargetId>,
    pub status: OutcomeStatus,
    pub observed_at_epoch_s: u64,
}

/// Authorization broker enforcing tenant/session/account/target/purpose isolation,
/// monotonic revocation, expiry, restart locking, and redacted outcomes.
pub struct Broker<P> {
    provider: P,
    grants: BTreeMap<GrantId, AuthorizationGrant>,
    audit: Vec<AuditRecord>,
    next_receipt_seq: u64,
    next_audit_seq: u64,
}

impl<P: CredentialProvider> Broker<P> {
    /// Creates a new broker backed by `provider`.
    pub fn new(provider: P) -> Self {
        Self {
            provider,
            grants: BTreeMap::new(),
            audit: Vec::new(),
            next_receipt_seq: 1,
            next_audit_seq: 1,
        }
    }

    /// Issues an explicit, bounded authorization grant.
    ///
    /// Forbidden actions (`PlaintextExport`, `ArbitraryExecInject`,
    /// `BrowserSessionExtract`) and invalid expiry windows fail closed.
    pub fn issue_grant(
        &mut self,
        grant: AuthorizationGrant,
        now_epoch_s: u64,
    ) -> Result<GrantMetadata, SanitizedError> {
        if grant.action.is_forbidden() {
            return Err(SanitizedError::new(
                ErrorCode::Unsupported,
                "requested action is forbidden by credential broker policy",
            ));
        }
        if grant.expires_at_epoch_s <= now_epoch_s
            || grant.expires_at_epoch_s <= grant.issued_at_epoch_s
        {
            return Err(SanitizedError::new(
                ErrorCode::InvalidInput,
                "grant expiry must be in the future and after issued_at_epoch_s",
            ));
        }
        if grant.status != GrantStatus::Active {
            return Err(SanitizedError::new(
                ErrorCode::InvalidInput,
                "newly issued grants must start in Active state",
            ));
        }
        if self.grants.contains_key(&grant.grant_id) {
            return Err(SanitizedError::new(
                ErrorCode::InvalidInput,
                "grant_id already exists",
            ));
        }

        let meta = GrantMetadata::from(&grant);
        self.record_audit(
            AuditAction::GrantIssued,
            Some(grant.tenant_id.clone()),
            Some(grant.session_id.clone()),
            Some(grant.grant_id.clone()),
            Some(grant.target_id.clone()),
            OutcomeStatus::Approved,
            now_epoch_s,
        );
        self.grants.insert(grant.grant_id.clone(), grant);
        Ok(meta)
    }

    /// Revokes a grant scoped to `tenant_id`. Revocation is strictly monotonic.
    pub fn revoke_grant(
        &mut self,
        tenant_id: &TenantId,
        grant_id: &GrantId,
        now_epoch_s: u64,
    ) -> Result<GrantMetadata, SanitizedError> {
        let Some(grant) = self.grants.get_mut(grant_id) else {
            return Err(SanitizedError::new(
                ErrorCode::GrantNotFound,
                "grant not found",
            ));
        };
        if &grant.tenant_id != tenant_id {
            return Err(SanitizedError::new(
                ErrorCode::GrantNotFound,
                "grant not found",
            ));
        }
        grant.status = GrantStatus::Revoked;
        let meta = GrantMetadata::from(&*grant);
        self.record_audit(
            AuditAction::GrantRevoked,
            Some(meta.tenant_id.clone()),
            Some(meta.session_id.clone()),
            Some(meta.grant_id.clone()),
            Some(meta.target_id.clone()),
            OutcomeStatus::Revoked,
            now_epoch_s,
        );
        Ok(meta)
    }

    /// Cancels all grants belonging to `(tenant_id, session_id)`.
    ///
    /// Cancelled grants cannot be reactivated.
    pub fn cancel_session(
        &mut self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        now_epoch_s: u64,
    ) -> usize {
        let mut count = 0usize;
        let mut targets = Vec::new();
        for grant in self.grants.values_mut() {
            if &grant.tenant_id == tenant_id
                && &grant.session_id == session_id
                && grant.status == GrantStatus::Active
            {
                grant.status = GrantStatus::Cancelled;
                count += 1;
                targets.push((grant.grant_id.clone(), grant.target_id.clone()));
            }
        }
        for (grant_id, target_id) in targets {
            self.record_audit(
                AuditAction::SessionCancelled,
                Some(tenant_id.clone()),
                Some(session_id.clone()),
                Some(grant_id),
                Some(target_id),
                OutcomeStatus::Cancelled,
                now_epoch_s,
            );
        }
        count
    }

    /// Simulates a broker restart: ephemeral grants are invalidated (`Cancelled`)
    /// so sessions must explicitly re-authorize after restart.
    pub fn simulate_restart(&mut self, now_epoch_s: u64) {
        for grant in self.grants.values_mut() {
            if grant.status == GrantStatus::Active {
                grant.status = GrantStatus::Cancelled;
            }
        }
        self.record_audit(
            AuditAction::BrokerRestarted,
            None,
            None,
            None,
            None,
            OutcomeStatus::Cancelled,
            now_epoch_s,
        );
    }

    /// Lists non-secret grant metadata visible strictly within `(tenant_id, session_id)`.
    pub fn list_session_grants(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
    ) -> Vec<GrantMetadata> {
        self.grants
            .values()
            .filter(|g| &g.tenant_id == tenant_id && &g.session_id == session_id)
            .map(GrantMetadata::from)
            .collect()
    }

    /// Returns non-secret audit records belonging to `tenant_id`.
    pub fn audit_log_for_tenant(&self, tenant_id: &TenantId) -> Vec<&AuditRecord> {
        self.audit
            .iter()
            .filter(|r| r.tenant_id.as_ref() == Some(tenant_id))
            .collect()
    }

    /// Executes an authorized action strictly inside the trusted boundary and
    /// returns a non-secret [`OutcomeReceipt`].
    pub fn execute<A: BrokerAction>(
        &mut self,
        request: &BrokerRequest,
        action_impl: &A,
        now_epoch_s: u64,
    ) -> Result<OutcomeReceipt, SanitizedError> {
        if request.action.is_forbidden() {
            let err = SanitizedError::new(
                ErrorCode::Unsupported,
                "requested action is forbidden by credential broker policy",
            );
            self.record_audit(
                AuditAction::ExecuteDenied,
                Some(request.tenant_id.clone()),
                Some(request.session_id.clone()),
                Some(request.grant_id.clone()),
                Some(request.target_id.clone()),
                err.to_outcome_status(),
                now_epoch_s,
            );
            return Err(err);
        }

        let check = self.admit_request(request, now_epoch_s);
        let credential_ref = match check {
            Ok(cred_ref) => cred_ref,
            Err(err) => {
                self.record_audit(
                    AuditAction::ExecuteDenied,
                    Some(request.tenant_id.clone()),
                    Some(request.session_id.clone()),
                    Some(request.grant_id.clone()),
                    Some(request.target_id.clone()),
                    err.to_outcome_status(),
                    now_epoch_s,
                );
                return Err(err);
            }
        };

        // Scrub both success and failure outputs while the active secret is
        // still in scope, so raw secret bytes cannot reach a receipt or error.
        let result = self.provider.with_secret(
            &request.tenant_id,
            &request.account_id,
            &credential_ref,
            |secret| {
                let raw_secret = std::str::from_utf8(secret.expose_for_action()).ok();
                let scrub = |text: &str| {
                    let scrubbed = match raw_secret {
                        Some(value) => scrub_exact_secret(text, value),
                        None => text.to_string(),
                    };
                    redact_sensitive(&scrubbed)
                };
                match action_impl.perform(request, secret) {
                    Ok(summary) => Ok(scrub(&summary)),
                    Err(err) => Err(SanitizedError::new(err.code(), scrub(err.message()))),
                }
            },
        );

        match result {
            Ok(summary) => {
                let receipt_id = self.next_receipt_id();
                let receipt = OutcomeReceipt {
                    receipt_id,
                    grant_id: request.grant_id.clone(),
                    tenant_id: request.tenant_id.clone(),
                    session_id: request.session_id.clone(),
                    account_id: request.account_id.clone(),
                    target_id: request.target_id.clone(),
                    purpose_id: request.purpose_id.clone(),
                    action: request.action,
                    status: OutcomeStatus::Approved,
                    summary,
                    observed_at_epoch_s: now_epoch_s,
                };
                self.record_audit(
                    AuditAction::ExecuteApproved,
                    Some(request.tenant_id.clone()),
                    Some(request.session_id.clone()),
                    Some(request.grant_id.clone()),
                    Some(request.target_id.clone()),
                    OutcomeStatus::Approved,
                    now_epoch_s,
                );
                Ok(receipt)
            }
            Err(err) => {
                self.record_audit(
                    AuditAction::ExecuteDenied,
                    Some(request.tenant_id.clone()),
                    Some(request.session_id.clone()),
                    Some(request.grant_id.clone()),
                    Some(request.target_id.clone()),
                    err.to_outcome_status(),
                    now_epoch_s,
                );
                Err(err)
            }
        }
    }

    fn admit_request(
        &mut self,
        request: &BrokerRequest,
        now_epoch_s: u64,
    ) -> Result<CredentialRef, SanitizedError> {
        let Some(grant) = self.grants.get_mut(&request.grant_id) else {
            return Err(SanitizedError::new(
                ErrorCode::GrantNotFound,
                "grant not found",
            ));
        };
        if grant.tenant_id != request.tenant_id {
            // Do not leak grant existence across tenants.
            return Err(SanitizedError::new(
                ErrorCode::GrantNotFound,
                "grant not found",
            ));
        }
        if grant.session_id != request.session_id {
            return Err(SanitizedError::new(
                ErrorCode::SessionMismatch,
                "grant is not bound to this session",
            ));
        }
        match grant.status {
            GrantStatus::Revoked => {
                return Err(SanitizedError::new(
                    ErrorCode::Revoked,
                    "grant has been revoked",
                ));
            }
            GrantStatus::Cancelled => {
                return Err(SanitizedError::new(
                    ErrorCode::Cancelled,
                    "grant has been cancelled",
                ));
            }
            GrantStatus::Expired => {
                return Err(SanitizedError::new(ErrorCode::Expired, "grant has expired"));
            }
            GrantStatus::Active => {}
        }
        if now_epoch_s >= grant.expires_at_epoch_s {
            grant.status = GrantStatus::Expired;
            return Err(SanitizedError::new(ErrorCode::Expired, "grant has expired"));
        }
        if grant.account_id != request.account_id {
            return Err(SanitizedError::new(
                ErrorCode::AccountMismatch,
                "grant is not bound to this account",
            ));
        }
        if grant.target_id != request.target_id {
            return Err(SanitizedError::new(
                ErrorCode::TargetMismatch,
                "grant is not bound to this target",
            ));
        }
        if grant.purpose_id != request.purpose_id {
            return Err(SanitizedError::new(
                ErrorCode::PurposeMismatch,
                "grant is not bound to this purpose",
            ));
        }
        if grant.action != request.action {
            return Err(SanitizedError::new(
                ErrorCode::ActionDenied,
                "grant does not authorize this action",
            ));
        }
        Ok(grant.credential_ref.clone())
    }

    fn next_receipt_id(&mut self) -> ReceiptId {
        let id = ReceiptId::new(format!("rcpt-{}", self.next_receipt_seq))
            .expect("generated receipt id is valid");
        self.next_receipt_seq += 1;
        id
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &mut self,
        action: AuditAction,
        tenant_id: Option<TenantId>,
        session_id: Option<SessionId>,
        grant_id: Option<GrantId>,
        target_id: Option<TargetId>,
        status: OutcomeStatus,
        observed_at_epoch_s: u64,
    ) {
        let record = AuditRecord {
            sequence: self.next_audit_seq,
            action,
            tenant_id,
            session_id,
            grant_id,
            target_id,
            status,
            observed_at_epoch_s,
        };
        self.next_audit_seq += 1;
        self.audit.push(record);
    }
}
