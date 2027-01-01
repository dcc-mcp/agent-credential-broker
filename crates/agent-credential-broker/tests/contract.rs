//! Phase 1 synthetic-only contract tests for `agent-credential-broker`.
//!
//! All values below are generated dummy strings. No real accounts, tokens,
//! environment variables, browser sessions, or CLI logins are touched.

use agent_credential_broker::{
    contains_raw_secret_material, redact_sensitive, AccountId, ActionKind, AuditAction,
    AuthorizationGrant, Broker, BrokerRequest, CredentialRef, CredentialStoreEntry, ErrorCode,
    GrantId, GrantStatus, OutcomeStatus, PurposeId, SecretBuffer, SessionId, SyntheticAction,
    SyntheticCredentialProvider, TargetId, TenantId,
};

const DUMMY_SECRET_A: &str = "dummy_syn_value_alpha_0001";
const DUMMY_SECRET_B: &str = "dummy_syn_value_bravo_0002";

fn sample_fixture() -> (
    Broker<SyntheticCredentialProvider>,
    AuthorizationGrant,
    BrokerRequest,
) {
    let mut provider = SyntheticCredentialProvider::new();
    provider.insert_dummy(
        CredentialStoreEntry {
            tenant_id: TenantId::new("tenant-alpha").unwrap(),
            account_id: AccountId::new("acct-1").unwrap(),
            credential_ref: CredentialRef::new("vault:acct-1/repo-read").unwrap(),
        },
        DUMMY_SECRET_A.as_bytes().to_vec(),
    );
    provider.insert_dummy(
        CredentialStoreEntry {
            tenant_id: TenantId::new("tenant-beta").unwrap(),
            account_id: AccountId::new("acct-1").unwrap(),
            credential_ref: CredentialRef::new("vault:acct-1/repo-read").unwrap(),
        },
        DUMMY_SECRET_B.as_bytes().to_vec(),
    );

    let grant = AuthorizationGrant {
        grant_id: GrantId::new("grant-1").unwrap(),
        tenant_id: TenantId::new("tenant-alpha").unwrap(),
        session_id: SessionId::new("sess-1").unwrap(),
        account_id: AccountId::new("acct-1").unwrap(),
        target_id: TargetId::new("target:repo-readonly").unwrap(),
        purpose_id: PurposeId::new("purpose:list-checks").unwrap(),
        action: ActionKind::ReadResource,
        credential_ref: CredentialRef::new("vault:acct-1/repo-read").unwrap(),
        issued_at_epoch_s: 100,
        expires_at_epoch_s: 200,
        status: GrantStatus::Active,
    };

    let request = BrokerRequest {
        grant_id: grant.grant_id.clone(),
        tenant_id: grant.tenant_id.clone(),
        session_id: grant.session_id.clone(),
        account_id: grant.account_id.clone(),
        target_id: grant.target_id.clone(),
        purpose_id: grant.purpose_id.clone(),
        action: grant.action,
        operation_label: "list-synthetic-items".to_string(),
    };

    (Broker::new(provider), grant, request)
}

#[test]
fn approved_action_succeeds_without_leaking_dummy_secret() {
    let (mut broker, grant, request) = sample_fixture();
    broker.issue_grant(grant, 100).unwrap();

    let action = SyntheticAction::new(b"dummy_syn_value_alpha_");
    let receipt = broker.execute(&request, &action, 150).unwrap();

    assert_eq!(receipt.status, OutcomeStatus::Approved);
    assert!(!format!("{receipt:?}").contains(DUMMY_SECRET_A));
    assert!(!receipt.summary.contains(DUMMY_SECRET_A));

    let audit = broker.audit_log_for_tenant(&request.tenant_id);
    assert_eq!(audit.len(), 2);
    assert!(!format!("{audit:?}").contains(DUMMY_SECRET_A));

    let meta = broker.list_session_grants(&request.tenant_id, &request.session_id);
    assert_eq!(meta.len(), 1);
    assert!(!format!("{meta:?}").contains(DUMMY_SECRET_A));
}

#[test]
fn denies_unapproved_action_wrong_account_target_and_purpose() {
    let (mut broker, grant, request) = sample_fixture();
    broker.issue_grant(grant, 100).unwrap();
    let action = SyntheticAction::new(b"dummy_syn_value_alpha_");

    let mut wrong_action = request.clone();
    wrong_action.action = ActionKind::WriteResource;
    assert_eq!(
        broker
            .execute(&wrong_action, &action, 120)
            .unwrap_err()
            .code(),
        ErrorCode::ActionDenied
    );

    let mut wrong_account = request.clone();
    wrong_account.account_id = AccountId::new("acct-other").unwrap();
    assert_eq!(
        broker
            .execute(&wrong_account, &action, 120)
            .unwrap_err()
            .code(),
        ErrorCode::AccountMismatch
    );

    let mut wrong_target = request.clone();
    wrong_target.target_id = TargetId::new("target:other").unwrap();
    assert_eq!(
        broker
            .execute(&wrong_target, &action, 120)
            .unwrap_err()
            .code(),
        ErrorCode::TargetMismatch
    );

    let mut wrong_purpose = request.clone();
    wrong_purpose.purpose_id = PurposeId::new("purpose:other").unwrap();
    assert_eq!(
        broker
            .execute(&wrong_purpose, &action, 120)
            .unwrap_err()
            .code(),
        ErrorCode::PurposeMismatch
    );
}

#[test]
fn enforces_expiry_and_monotonic_revocation() {
    let (mut broker, grant, request) = sample_fixture();
    broker.issue_grant(grant.clone(), 100).unwrap();
    let action = SyntheticAction::new(b"dummy_syn_value_alpha_");

    // Exact boundary `now == expires_at` fails closed.
    assert_eq!(
        broker.execute(&request, &action, 200).unwrap_err().code(),
        ErrorCode::Expired
    );

    // A second active grant revoked explicitly stays revoked even within TTL.
    let mut grant2 = grant.clone();
    grant2.grant_id = GrantId::new("grant-2").unwrap();
    let mut req2 = request.clone();
    req2.grant_id = grant2.grant_id.clone();

    broker.issue_grant(grant2, 100).unwrap();
    let revoked = broker
        .revoke_grant(&req2.tenant_id, &req2.grant_id, 110)
        .unwrap();
    assert_eq!(revoked.status, GrantStatus::Revoked);
    assert_eq!(
        broker.execute(&req2, &action, 115).unwrap_err().code(),
        ErrorCode::Revoked
    );

    // Re-issuing the same grant ID cannot reactivate a revoked grant.
    assert_eq!(
        broker
            .issue_grant(
                AuthorizationGrant {
                    grant_id: req2.grant_id.clone(),
                    tenant_id: req2.tenant_id.clone(),
                    session_id: req2.session_id.clone(),
                    account_id: req2.account_id.clone(),
                    target_id: req2.target_id.clone(),
                    purpose_id: req2.purpose_id.clone(),
                    action: req2.action,
                    credential_ref: CredentialRef::new("vault:acct-1/repo-read").unwrap(),
                    issued_at_epoch_s: 120,
                    expires_at_epoch_s: 300,
                    status: GrantStatus::Active,
                },
                120
            )
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
}

#[test]
fn cancellation_and_restart_invalidate_active_grants() {
    let (mut broker, grant, request) = sample_fixture();
    broker.issue_grant(grant.clone(), 100).unwrap();
    let action = SyntheticAction::new(b"dummy_syn_value_alpha_");

    assert_eq!(
        broker.cancel_session(&request.tenant_id, &request.session_id, 110),
        1
    );
    assert_eq!(
        broker.execute(&request, &action, 115).unwrap_err().code(),
        ErrorCode::Cancelled
    );

    let mut grant2 = grant.clone();
    grant2.grant_id = GrantId::new("grant-restart").unwrap();
    let mut req2 = request.clone();
    req2.grant_id = grant2.grant_id.clone();

    broker.issue_grant(grant2, 120).unwrap();
    broker.simulate_restart(130);
    assert_eq!(
        broker.execute(&req2, &action, 131).unwrap_err().code(),
        ErrorCode::Cancelled
    );

    // Repeated cancellation is idempotent and does not duplicate the audit record.
    assert_eq!(
        broker.cancel_session(&request.tenant_id, &request.session_id, 132),
        0
    );
    assert_eq!(
        broker
            .audit_log_for_tenant(&request.tenant_id)
            .iter()
            .filter(|record| record.action == AuditAction::SessionCancelled)
            .count(),
        1
    );

    // An expired grant is preserved as Expired and is not rewritten as Cancelled.
    let mut grant3 = grant.clone();
    grant3.grant_id = GrantId::new("grant-expired").unwrap();
    grant3.issued_at_epoch_s = 140;
    grant3.expires_at_epoch_s = 150;
    let mut req3 = request.clone();
    req3.grant_id = grant3.grant_id.clone();
    broker.issue_grant(grant3, 140).unwrap();
    assert_eq!(
        broker.execute(&req3, &action, 150).unwrap_err().code(),
        ErrorCode::Expired
    );
    assert_eq!(
        broker.cancel_session(&request.tenant_id, &request.session_id, 151),
        0
    );
    assert_eq!(
        broker
            .list_session_grants(&request.tenant_id, &request.session_id)
            .into_iter()
            .find(|meta| meta.grant_id == req3.grant_id)
            .unwrap()
            .status,
        GrantStatus::Expired
    );
}

#[test]
fn isolates_tenants_and_sessions() {
    let (mut broker, grant, request) = sample_fixture();
    broker.issue_grant(grant, 100).unwrap();
    let action = SyntheticAction::new(b"dummy_syn_value_alpha_");

    let other_tenant = TenantId::new("tenant-beta").unwrap();
    let other_session = SessionId::new("sess-2").unwrap();

    // Cross-tenant metadata and revoke cannot observe or alter tenant-alpha.
    assert!(broker
        .list_session_grants(&other_tenant, &request.session_id)
        .is_empty());
    assert!(broker.audit_log_for_tenant(&other_tenant).is_empty());
    assert_eq!(
        broker
            .revoke_grant(&other_tenant, &request.grant_id, 110)
            .unwrap_err()
            .code(),
        ErrorCode::GrantNotFound
    );

    // Cross-tenant execute hides grant existence.
    let mut cross_tenant = request.clone();
    cross_tenant.tenant_id = other_tenant;
    assert_eq!(
        broker
            .execute(&cross_tenant, &action, 115)
            .unwrap_err()
            .code(),
        ErrorCode::GrantNotFound
    );

    // Cross-session execute inside same tenant fails with SessionMismatch.
    let mut cross_session = request;
    cross_session.session_id = other_session;
    assert_eq!(
        broker
            .execute(&cross_session, &action, 115)
            .unwrap_err()
            .code(),
        ErrorCode::SessionMismatch
    );
}

#[test]
fn forbids_plaintext_export_exec_injection_and_browser_extraction() {
    let (mut broker, mut grant, mut request) = sample_fixture();
    let action = SyntheticAction::new(b"dummy_syn_value_alpha_");

    for forbidden in [
        ActionKind::PlaintextExport,
        ActionKind::ArbitraryExecInject,
        ActionKind::BrowserSessionExtract,
    ] {
        grant.action = forbidden;
        request.action = forbidden;
        assert_eq!(
            broker.issue_grant(grant.clone(), 100).unwrap_err().code(),
            ErrorCode::Unsupported
        );
        assert_eq!(
            broker.execute(&request, &action, 100).unwrap_err().code(),
            ErrorCode::Unsupported
        );
    }
}

#[test]
fn rejects_ambient_env_refs_and_raw_secret_patterns() {
    assert!(CredentialRef::new("env:MY_TOKEN").is_err());
    assert!(CredentialRef::new("plain-secret-ref").is_err());
    assert!(CredentialRef::new("vault:acct/ghp_1234567890abcdef").is_err());
    assert!(CredentialRef::new("broker:acct/sk-1234567890abcdef").is_err());
    assert!(CredentialRef::new("ref:Bearer abcdefgh12345678").is_err());

    assert!(contains_raw_secret_material("github_pat_1234567890abcdef"));
    assert!(contains_raw_secret_material(
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig"
    ));
    assert!(contains_raw_secret_material(
        "Authorization: Bearer  dummy_bearer_123"
    ));
    assert!(!contains_raw_secret_material("vault:acct-1/repo-read"));
}

#[test]
fn redacts_secret_values_from_errors_and_debug_output() {
    let (mut broker, grant, request) = sample_fixture();
    broker.issue_grant(grant, 100).unwrap();

    let leaky_action = SyntheticAction::new(b"dummy_syn_value_alpha_").with_forced_secret_error();
    let err = broker.execute(&request, &leaky_action, 110).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Failed);
    assert!(!err.message().contains(DUMMY_SECRET_A));
    assert!(!format!("{err}").contains(DUMMY_SECRET_A));
    assert!(!format!("{err:?}").contains(DUMMY_SECRET_A));

    let buf = SecretBuffer::from_synthetic_bytes(DUMMY_SECRET_A.as_bytes().to_vec());
    assert_eq!(format!("{buf:?}"), "[REDACTED]");

    let scrubbed = redact_sensitive("url?access_token=dummy_tok_12345&secret=dummy_sec_99");
    assert!(!scrubbed.contains("dummy_tok_12345"));
    assert!(!scrubbed.contains("dummy_sec_99"));
    assert!(scrubbed.contains("[REDACTED]"));

    let scrubbed_gh = redact_sensitive("failed with ghp_1234567890abcdef1234");
    assert!(!scrubbed_gh.contains("ghp_1234567890abcdef1234"));
    assert!(scrubbed_gh.contains("[REDACTED]"));

    let scrubbed_quoted = redact_sensitive("token=\"dummy_quoted_token_123\"");
    assert_eq!(scrubbed_quoted, "token=[REDACTED]");
    let scrubbed_single_quoted = redact_sensitive("secret='dummy_single_quoted_123'");
    assert_eq!(scrubbed_single_quoted, "secret=[REDACTED]");
    let scrubbed_quoted_with_spaces = redact_sensitive("token=\"dummy quoted token 123\"");
    assert_eq!(scrubbed_quoted_with_spaces, "token=[REDACTED]");
    let scrubbed_multi_space = redact_sensitive("Authorization: Bearer  dummy_bearer_123");
    assert_eq!(scrubbed_multi_space, "Authorization: Bearer [REDACTED]");
    assert!(!scrubbed_multi_space.contains("dummy_bearer_123"));
}

#[test]
fn handles_non_ascii_input_without_panicking() {
    assert!(TenantId::new("é").is_ok());
    assert!(CredentialRef::new("vault:é").is_err());
    assert_eq!(
        redact_sensitive("café token=\"dummy_é_token_123\""),
        "café token=[REDACTED]"
    );
    assert!(contains_raw_secret_material("é Bearer  dummy_bearer_123"));
    assert!(!contains_raw_secret_material("café-tenant"));
}

#[test]
fn scrubs_active_secret_from_echoing_action_outcomes() {
    let (mut broker, grant, request) = sample_fixture();
    broker.issue_grant(grant, 100).unwrap();

    let echoing_action = SyntheticAction::new(b"dummy_syn_value_alpha_").with_secret_echo_summary();
    let receipt = broker.execute(&request, &echoing_action, 110).unwrap();
    assert_eq!(receipt.status, OutcomeStatus::Approved);
    assert!(!receipt.summary.contains(DUMMY_SECRET_A));
    assert_eq!(
        receipt.summary,
        "upstream accepted token=[REDACTED] for list-synthetic-items"
    );

    let leaky_action = SyntheticAction::new(b"dummy_syn_value_alpha_").with_forced_secret_error();
    let err = broker.execute(&request, &leaky_action, 111).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Failed);
    assert!(!err.message().contains(DUMMY_SECRET_A));
    assert_eq!(
        err.message(),
        "upstream rejected Authorization: Bearer [REDACTED]"
    );
}

#[test]
fn redacts_empty_key_value_assignments_without_duplicating_keys() {
    assert_eq!(redact_sensitive("token="), "token=");
    assert_eq!(redact_sensitive("secret=\"\""), "secret=\"\"");
    assert_eq!(redact_sensitive("api_key=  "), "api_key=  ");
    assert_eq!(redact_sensitive("token=&secret=\"\""), "token=&secret=\"\"");
    assert_eq!(
        redact_sensitive("token=&access_token=dummy_tok_12345"),
        "token=&access_token=[REDACTED]"
    );
}
