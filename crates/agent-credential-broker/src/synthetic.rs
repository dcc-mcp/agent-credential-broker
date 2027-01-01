//! In-memory synthetic credential provider for deterministic contract testing.
//!
//! This provider never reads environment variables, disk files, OS keychains,
//! browser state, or CLI credentials.

use std::collections::BTreeMap;

use crate::broker::{BrokerAction, CredentialProvider, CredentialStoreEntry, SecretBuffer};
use crate::types::{AccountId, BrokerRequest, CredentialRef, ErrorCode, SanitizedError, TenantId};

type StoreKey = (TenantId, AccountId, CredentialRef);

/// In-memory synthetic credential store keyed strictly by
/// `(tenant_id, account_id, credential_ref)`.
#[derive(Default)]
pub struct SyntheticCredentialProvider {
    entries: BTreeMap<StoreKey, Vec<u8>>,
}

impl SyntheticCredentialProvider {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a generated dummy credential value for contract tests.
    pub fn insert_dummy(&mut self, entry: CredentialStoreEntry, dummy_secret: impl Into<Vec<u8>>) {
        let key = (entry.tenant_id, entry.account_id, entry.credential_ref);
        self.entries.insert(key, dummy_secret.into());
    }

    /// Removes a dummy credential without touching any other tenant or account.
    pub fn remove_dummy(
        &mut self,
        tenant_id: &TenantId,
        account_id: &AccountId,
        credential_ref: &CredentialRef,
    ) -> bool {
        let key = (
            tenant_id.clone(),
            account_id.clone(),
            credential_ref.clone(),
        );
        self.entries.remove(&key).is_some()
    }

    /// Clears all in-memory dummy credentials (simulates lock or cold restart).
    pub fn lock_all(&mut self) {
        self.entries.clear();
    }
}

impl CredentialProvider for SyntheticCredentialProvider {
    fn with_secret<R>(
        &self,
        tenant_id: &TenantId,
        account_id: &AccountId,
        credential_ref: &CredentialRef,
        f: impl FnOnce(&SecretBuffer) -> Result<R, SanitizedError>,
    ) -> Result<R, SanitizedError> {
        let key = (
            tenant_id.clone(),
            account_id.clone(),
            credential_ref.clone(),
        );
        let Some(raw) = self.entries.get(&key) else {
            return Err(SanitizedError::new(
                ErrorCode::CredentialNotFound,
                "credential reference not available for tenant and account",
            ));
        };
        let buffer = SecretBuffer::from_synthetic_bytes(raw.clone());
        f(&buffer)
    }
}

/// Deterministic outcome emitted by [`SyntheticAction`] without returning secret bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntheticResult {
    pub expected_secret_len: usize,
    pub label: String,
}

/// Synthetic in-boundary action verifying that the expected dummy credential
/// arrived inside the trusted boundary while returning only non-secret text.
pub struct SyntheticAction {
    expected_prefix: Vec<u8>,
    force_fail_with_secret: bool,
}

impl SyntheticAction {
    /// Creates a synthetic action checking only that the secret starts with
    /// `expected_prefix` (never echoing the secret in output).
    pub fn new(expected_prefix: impl Into<Vec<u8>>) -> Self {
        Self {
            expected_prefix: expected_prefix.into(),
            force_fail_with_secret: false,
        }
    }

    /// Configures the action to simulate an upstream error echoing secret text,
    /// verifying that [`SanitizedError`] scrubs it before crossing the boundary.
    pub fn with_forced_secret_error(mut self) -> Self {
        self.force_fail_with_secret = true;
        self
    }
}

impl BrokerAction for SyntheticAction {
    fn perform(
        &self,
        request: &BrokerRequest,
        secret: &SecretBuffer,
    ) -> Result<String, SanitizedError> {
        if self.force_fail_with_secret {
            let text = String::from_utf8_lossy(secret.expose_for_action());
            return Err(SanitizedError::new(
                ErrorCode::Failed,
                format!("upstream rejected Authorization: Bearer {text}"),
            ));
        }
        if !secret
            .expose_for_action()
            .starts_with(&self.expected_prefix)
        {
            return Err(SanitizedError::new(
                ErrorCode::Failed,
                "credential verification mismatch inside boundary",
            ));
        }
        Ok(format!(
            "synthetic {:?} completed for {}",
            request.action, request.operation_label
        ))
    }
}
