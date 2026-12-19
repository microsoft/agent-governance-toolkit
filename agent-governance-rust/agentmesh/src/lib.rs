// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! # Agent Governance Rust SDK
//!
//! Rust SDK for the [Agent Governance Toolkit](https://github.com/microsoft/agent-governance-toolkit)
//! — policy evaluation, trust scoring, hash-chain audit logging, and Ed25519 agent identity.
//!
//! ## Quick Start
//!
//! ```rust
//! use agentmesh::AgentMeshClient;
//!
//! let client = AgentMeshClient::new("my-agent")
//!     .expect("failed to create client");
//!
//! // Fail closed: an action is refused if its audit record cannot be written.
//! let result = client.try_execute_with_governance("data.read", None)
//!     .expect("governed action with an audit record");
//! assert!(result.allowed);
//! ```
//!
//! [`AgentMeshClient::execute_with_governance`] is infallible and can proceed
//! with no audit record when a store is unavailable; prefer the `try_` form
//! whenever the audit trail is required.

#![cfg_attr(test, allow(deprecated))]

pub mod audit;
mod audit_store;
pub mod context;
pub mod context_audit;
pub mod control_support;
pub mod credential_vault;
pub mod governance_support;
pub mod healthcare_identifiers;
pub mod identity;
pub mod identity_support;
pub mod integration_support;
pub mod lifecycle;
/// Deprecated: use the [`agentmesh-mcp`](https://crates.io/crates/agentmesh-mcp) crate directly.
///
/// `agentmesh::mcp` is a compatibility re-export of `agentmesh_mcp::mcp` and
/// will be removed in the next major release. Standardize new code on the
/// `agentmesh-mcp` crate.
///
/// Tracking issue:
/// <https://github.com/microsoft/agent-governance-toolkit/issues/2013>.
#[deprecated(
    since = "3.5.0",
    note = "use the `agentmesh-mcp` crate directly; `agentmesh::mcp` will be removed in the next major release (see issue #2013)"
)]
pub mod mcp {
    pub use agentmesh_mcp::mcp::*;
}
pub mod normalize;
pub mod policy;
pub mod policy_data;
pub mod prompt_injection;
pub mod prompt_injection_embedding;
pub mod protocol_facets;
pub(crate) mod regex_cache;
pub mod reward_support;
pub mod rings;
pub mod sandbox;
pub mod skill_audit;
#[cfg(feature = "telemetry")]
pub mod telemetry;
pub mod trust;
pub mod trust_support;
pub mod types;

pub use agent_control_specification::{AgentControl, Manifest};

pub use agentmesh_mcp::mcp::*;
pub use audit::{AuditLogger, PersistenceError};
pub use control_support::{
    CircuitBreaker, CircuitState, ErrorBudget, HealthStatus, IncidentRecord, KillSwitch,
    KillSwitchDecision, KillSwitchEvent, KillSwitchReason, KillSwitchRegistry, KillSwitchScope,
    ObjectiveEvaluation, ServiceHealthReport, ServiceLevelObjective, SloEngine,
};
pub use governance_support::{
    annex_iv_to_json, annex_iv_to_markdown, load_cedar_into_engine, load_rego_into_engine,
    ActionRequest, AgentRiskProfile, AnnexIVDocument, AnnexIVSection, AuditChain, AuditSink,
    AuthorityDecision, AuthorityRequest, CedarDecision, CedarEvaluation, CedarEvaluator,
    ClassificationResult, ComplianceEngine, ComplianceFramework, ComplianceReport,
    ComplianceViolation, ConditionOperator, DataClassification, DefaultAuthorityResolver,
    DelegationInfo, EUAIActRiskClassifier, FederationDecision, FederationEngine, FederationStore,
    FileAuditSink, FileFederationStore, HashChainVerifier, InMemoryFederationStore, OPADecision,
    OPAEvaluation, OPAEvaluator, OrgPolicy, OrgPolicyDecision, OrgPolicyRule, OrgTrustAgreement,
    PolicyBackendDiagnostic, PolicyBackendTrace, PolicyCategory, PolicyDelegation,
    PolicyDiagnosticSeverity, PolicyEvaluator, PolicyRuleTrace, RiskLevel as GovernanceRiskLevel,
    ShadowMode, ShadowResult, SignedAuditEntry, TechnicalDocumentationExporter, TrustCondition,
    TrustDefaults, TrustInfo, TrustPolicy, TrustPolicyDecision, TrustRule,
};
pub use healthcare_identifiers::{
    find_healthcare_identifiers, HealthcareIdentifierKind, HealthcareIdentifierMatch,
};
pub use identity::{AgentIdentity, PublicIdentity};
pub use identity_support::{
    from_jwk, from_jwks, to_jwk, to_jwks, AgentDID, AgentNamespace, Credential, CredentialManager,
    CredentialStatus, DelegationLink, HumanSponsor, KeyRotationManager, KeyStore, MTLSConfig,
    MTLSIdentityVerifier, NamespaceManager, NamespaceRule, PKCS11KeyStore, RevocationEntry,
    RevocationList, RiskLevel, RiskScore as IdentityRiskScore, RiskScorer, RiskSeverity,
    RiskSignal, SPIFFEIdentity, SPIFFERegistry, ScopeChain, SoftwareKeyStore, SvidType,
    UserContext, SVID,
};
pub use integration_support::{
    DetectionBasis, DiscoveredAgent, DiscoveryEvidence, DiscoveryInventory,
    DiscoveryInventorySummary, DiscoveryReconciler, DiscoveryRecord, DiscoveryRiskAssessment,
    DiscoveryRiskLevel, DiscoveryRiskScorer, DiscoveryScanResult, DiscoveryScanner,
    DiscoveryStatus, DriftResult, ExecutionRequest, ExecutionResponse, FrameworkAdapter,
    FrameworkExecutionResult, FrameworkGovernanceAdapter, FrameworkHostConfig, FrameworkKind,
    FrameworkResponse, GovernanceEvent, GovernanceEventType, GovernanceHook, GovernanceMiddleware,
    ProcessSnapshot, PromptDefenseEvaluator, PromptDefenseFinding, PromptDefenseReport,
    PromptRiskLevel, RegisteredAgent, ResponseGovernanceAssessment, ShadowAgent,
};
pub use lifecycle::{LifecycleEvent, LifecycleManager, LifecycleState};
pub use policy::{PolicyEngine, PolicyError};
pub use prompt_injection::{
    AuditRecord as PromptInjectionAuditRecord, DetectionConfig as PromptInjectionDetectionConfig,
    DetectionEvidenceBackend as PromptInjectionEvidenceBackend,
    DetectionOptions as PromptInjectionDetectionOptions, DetectionResult as PromptInjectionResult,
    EmbeddingSignalBackend as PromptInjectionEmbeddingSignalBackend,
    EvidenceSignal as PromptInjectionEvidenceSignal, InjectionType, PromptInjectionConfig,
    PromptInjectionDetector, PromptInjectionError, Sensitivity as PromptInjectionSensitivity,
    ThreatLevel as PromptInjectionThreatLevel,
};
pub use protocol_facets::{
    default_registry, extract_k8s_facets, extract_protocol_facets, extract_protocol_facets_with,
    extract_sql_facets, FacetRegistry,
};
pub use reward_support::{
    AgentRewardState, ContributionWeightedStrategy, DimensionType, DistributionResult,
    EqualSplitStrategy, HierarchicalStrategy, InteractionEdge, NetworkTrustEngine, ParticipantInfo,
    RewardAllocation, RewardConfig, RewardDimension, RewardDistributor, RewardEngine, RewardPool,
    RewardSignal, RewardStrategy, RewardTrustScore, TrustEvent, TrustWeightedStrategy,
};
pub use rings::{Ring, RingEnforcer};
pub use skill_audit::{
    build_skill_audit_metadata, hash_context, SkillAuditMetadata, TrustedSkillMetadataSource,
};
pub use trust::{TrustConfig, TrustManager};
pub use trust_support::{
    CapabilityGrant, CapabilityRegistry, CapabilityScope, CardRegistry, HandshakeChallenge,
    HandshakeResponse, HandshakeResult, HandshakeTrustLevel, PeerInfo, ProtocolBridge, TrustBridge,
    TrustHandshake, TrustedAgentCard,
};
pub use types::{
    AuditEntry, AuditFilter, CandidateDecision, ConflictResolutionStrategy, GovernanceResult,
    PolicyDecision, PolicyScope, ResolutionResult, TrustScore, TrustTier,
};

use std::collections::HashMap;

/// Unified governance client combining identity, policy, trust, and audit.
///
/// This is the primary entry point for most users.
pub struct AgentMeshClient {
    pub identity: AgentIdentity,
    pub trust: TrustManager,
    pub policy: PolicyEngine,
    pub audit: AuditLogger,
    #[cfg(feature = "telemetry")]
    telemetry_sink: std::sync::Arc<dyn telemetry::TelemetrySink>,
}

/// Builder options for [`AgentMeshClient`].
#[derive(Default)]
pub struct ClientOptions {
    pub capabilities: Vec<String>,
    pub trust_config: Option<TrustConfig>,
    pub policy_yaml: Option<String>,
    #[cfg(feature = "telemetry")]
    pub telemetry_sink: Option<std::sync::Arc<dyn telemetry::TelemetrySink>>,
}

impl AgentMeshClient {
    /// Create a new client with default configuration.
    pub fn new(agent_id: &str) -> Result<Self, ClientError> {
        Self::with_options(agent_id, ClientOptions::default())
    }

    /// Create a new client with custom options.
    pub fn with_options(agent_id: &str, opts: ClientOptions) -> Result<Self, ClientError> {
        let identity =
            AgentIdentity::generate(agent_id, opts.capabilities).map_err(ClientError::Identity)?;

        let trust_config = opts.trust_config.unwrap_or_default();
        let trust = TrustManager::new(trust_config);

        let policy = PolicyEngine::new();
        if let Some(yaml) = &opts.policy_yaml {
            policy.load_from_yaml(yaml).map_err(ClientError::Policy)?;
        }

        Ok(Self {
            identity,
            trust,
            policy,
            audit: AuditLogger::new(),
            #[cfg(feature = "telemetry")]
            telemetry_sink: opts
                .telemetry_sink
                .unwrap_or_else(|| std::sync::Arc::new(telemetry::NoopTelemetrySink)),
        })
    }

    /// Run an action through the full governance pipeline, failing closed if
    /// a durable audit store is configured but the entry cannot be written.
    ///
    /// Unlike [`execute_with_governance`](Self::execute_with_governance), this
    /// returns an error instead of proceeding with an unrecorded action when
    /// the store is unavailable, damaged, conflicted, or the lock times out.
    /// Memory-only loggers behave as in the infallible path.
    ///
    /// Storage readiness is checked before policy evaluation, so a refusal
    /// detected there (closed, damaged, conflicted, a pending backlog that
    /// cannot be drained, or lock unavailable) does not spend policy quota and
    /// emits no telemetry.
    ///
    /// That check is not a write guarantee. A read-only store or a full disk
    /// with no pending entries can pass it; policy evaluation then runs and may
    /// consume rate-limit quota, and the subsequent append fails. Lock
    /// contention can end the same way: the check succeeds, but the append
    /// cannot complete. In those cases the call returns a storage error and no
    /// successful audit telemetry is emitted, but policy quota may already have
    /// been consumed.
    pub fn try_execute_with_governance(
        &self,
        action: &str,
        context: Option<&HashMap<String, policy_data::Value>>,
    ) -> Result<GovernanceResult, PersistenceError> {
        self.audit.ensure_store_available()?;
        #[cfg(feature = "telemetry")]
        let policy_start = std::time::Instant::now();
        let decision = self.policy.evaluate(action, context);
        #[cfg(feature = "telemetry")]
        let policy_elapsed = policy_start.elapsed();
        let audit_entry = self
            .audit
            .try_log(&self.identity.did, action, decision.label())?;
        #[cfg(feature = "telemetry")]
        {
            let event = telemetry::PolicyTelemetryEvent::new(
                &self.identity.did,
                action,
                &decision,
                policy_elapsed,
            );
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.telemetry_sink.record_policy_evaluation(&event);
            }));
        }
        let trust_score = self.trust.get_trust_score(&self.identity.did);

        match &decision {
            PolicyDecision::Allow => self.trust.record_success(&self.identity.did),
            PolicyDecision::Deny(_) => self.trust.record_failure(&self.identity.did),
            _ => {}
        }

        Ok(GovernanceResult {
            allowed: decision.is_allowed(),
            decision,
            trust_score,
            audit_entry,
        })
    }

    /// Run an action through the full governance pipeline:
    /// policy → audit → trust update.
    ///
    /// **This method can proceed with no audit record.** `log()` is
    /// infallible: if a durable store is configured but unavailable (lock
    /// timeout, read-only store, damaged bytes), the entry is held in memory
    /// as `Pending` and the action still returns here with `allowed` set. Use
    /// [`try_execute_with_governance`](Self::try_execute_with_governance) when
    /// an action must not proceed without an audit record.
    pub fn execute_with_governance(
        &self,
        action: &str,
        context: Option<&HashMap<String, policy_data::Value>>,
    ) -> GovernanceResult {
        #[cfg(feature = "telemetry")]
        let policy_start = std::time::Instant::now();
        let decision = self.policy.evaluate(action, context);
        #[cfg(feature = "telemetry")]
        {
            let event = telemetry::PolicyTelemetryEvent::new(
                &self.identity.did,
                action,
                &decision,
                policy_start.elapsed(),
            );
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.telemetry_sink.record_policy_evaluation(&event);
            }));
        }
        let audit_entry = self.audit.log(&self.identity.did, action, decision.label());
        let trust_score = self.trust.get_trust_score(&self.identity.did);

        match &decision {
            PolicyDecision::Allow => self.trust.record_success(&self.identity.did),
            PolicyDecision::Deny(_) => self.trust.record_failure(&self.identity.did),
            _ => {}
        }

        GovernanceResult {
            allowed: decision.is_allowed(),
            decision,
            trust_score,
            audit_entry,
        }
    }
}

/// Errors returned by [`AgentMeshClient`] construction.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("identity error: {0}")]
    Identity(identity::IdentityError),
    #[error("policy error: {0}")]
    Policy(policy::PolicyError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_default_allows_everything() {
        let client = AgentMeshClient::new("test-agent").unwrap();
        let result = client.execute_with_governance("anything", None);
        assert!(result.allowed);
        assert_eq!(result.decision, PolicyDecision::Allow);
    }

    #[test]
    fn test_client_with_policy() {
        let yaml = r#"
version: "1.0"
agent: test
policies:
  - name: gate
    type: capability
    allowed_actions:
      - "data.read"
    denied_actions:
      - "shell:*"
"#;
        let opts = ClientOptions {
            policy_yaml: Some(yaml.to_string()),
            ..Default::default()
        };
        let client = AgentMeshClient::with_options("test", opts).unwrap();

        let r1 = client.execute_with_governance("data.read", None);
        assert!(r1.allowed);

        let r2 = client.execute_with_governance("shell:rm", None);
        assert!(!r2.allowed);
        assert!(matches!(r2.decision, PolicyDecision::Deny(_)));
    }

    #[test]
    fn test_governance_updates_trust() {
        let client = AgentMeshClient::new("trust-test").unwrap();
        let did = client.identity.did.clone();

        client.execute_with_governance("action1", None); // allow → +trust
        client.execute_with_governance("action2", None); // allow → +trust
        let score = client.trust.get_trust_score(&did);
        assert!(score.score > 500);
    }

    #[test]
    fn test_governance_creates_audit_chain() {
        let client = AgentMeshClient::new("audit-test").unwrap();
        client.execute_with_governance("a", None);
        client.execute_with_governance("b", None);
        client.execute_with_governance("c", None);
        assert!(client.audit.verify());
        assert_eq!(client.audit.entries().len(), 3);
    }

    #[test]
    fn test_client_with_custom_trust_config() {
        let opts = ClientOptions {
            trust_config: Some(TrustConfig {
                initial_score: 800,
                threshold: 700,
                reward: 20,
                penalty: 100,
                persist_path: None,
                decay_rate: 0.95,
            }),
            ..Default::default()
        };
        let client = AgentMeshClient::with_options("custom-trust", opts).unwrap();
        let score = client.trust.get_trust_score(&client.identity.did);
        assert_eq!(score.score, 800);
        assert_eq!(score.tier, TrustTier::Trusted);
    }

    #[test]
    fn test_client_with_capabilities() {
        let opts = ClientOptions {
            capabilities: vec!["data.read".to_string(), "data.write".to_string()],
            ..Default::default()
        };
        let client = AgentMeshClient::with_options("cap-agent", opts).unwrap();
        assert_eq!(
            client.identity.capabilities,
            vec!["data.read", "data.write"]
        );
    }

    #[test]
    fn test_client_with_invalid_yaml_returns_error() {
        let opts = ClientOptions {
            policy_yaml: Some("not: valid: yaml: {{{{".to_string()),
            ..Default::default()
        };
        let result = AgentMeshClient::with_options("bad-yaml", opts);
        assert!(result.is_err());
        match result {
            Err(ClientError::Policy(_)) => {}
            other => panic!("expected ClientError::Policy, got {:?}", other.err()),
        }
    }

    #[test]
    fn test_multiple_governance_executions_build_audit_chain() {
        let client = AgentMeshClient::new("chain-agent").unwrap();
        for i in 0..5 {
            client.execute_with_governance(&format!("action.{}", i), None);
        }
        let entries = client.audit.entries();
        assert_eq!(entries.len(), 5);
        for (i, entry) in entries.iter().enumerate().take(5) {
            assert_eq!(entry.seq, i as u64);
        }
        // Each entry's prev_hash links to the previous entry's hash
        for window in entries.windows(2) {
            assert_eq!(window[1].previous_hash, window[0].hash);
        }
        assert!(client.audit.verify());
    }

    #[test]
    fn test_governance_with_denied_action_decreases_trust() {
        let yaml = r#"
version: "1.0"
agent: test
policies:
  - name: gate
    type: capability
    denied_actions:
      - "dangerous.*"
"#;
        let opts = ClientOptions {
            policy_yaml: Some(yaml.to_string()),
            ..Default::default()
        };
        let client = AgentMeshClient::with_options("deny-trust", opts).unwrap();
        let did = client.identity.did.clone();
        let initial = client.trust.get_trust_score(&did).score;
        client.execute_with_governance("dangerous.action", None);
        let after = client.trust.get_trust_score(&did).score;
        assert!(after < initial);
    }

    #[test]
    fn test_governance_with_approval_required_action() {
        let yaml = r#"
version: "1.0"
agent: test
policies:
  - name: deploy-gate
    type: approval
    actions:
      - "deploy.*"
    min_approvals: 3
"#;
        let opts = ClientOptions {
            policy_yaml: Some(yaml.to_string()),
            ..Default::default()
        };
        let client = AgentMeshClient::with_options("approval-test", opts).unwrap();
        let result = client.execute_with_governance("deploy.prod", None);
        assert!(!result.allowed);
        assert!(matches!(
            result.decision,
            PolicyDecision::RequiresApproval(_)
        ));
    }

    #[test]
    fn test_approval_required_action_preserves_trust_and_audits_label() {
        let yaml = r#"
version: "1.0"
agent: test
policies:
  - name: deploy-gate
    type: approval
    actions:
      - "deploy.*"
    min_approvals: 2
"#;
        let opts = ClientOptions {
            policy_yaml: Some(yaml.to_string()),
            ..Default::default()
        };
        let client = AgentMeshClient::with_options("approval-audit", opts).unwrap();
        let did = client.identity.did.clone();
        let before = client.trust.get_trust_score(&did).score;

        let result = client.execute_with_governance("deploy.production", None);
        let after = client.trust.get_trust_score(&did).score;

        assert!(!result.allowed);
        assert!(matches!(
            result.decision,
            PolicyDecision::RequiresApproval(_)
        ));
        assert_eq!(result.audit_entry.decision, "requires_approval");
        assert_eq!(after, before);
    }

    #[test]
    fn test_governance_with_rate_limited_action() {
        let yaml = r#"
version: "1.0"
agent: test
policies:
  - name: rate-gate
    type: rate_limit
    actions:
      - "api.*"
    max_calls: 2
    window: "60s"
"#;
        let opts = ClientOptions {
            policy_yaml: Some(yaml.to_string()),
            ..Default::default()
        };
        let client = AgentMeshClient::with_options("rate-test", opts).unwrap();
        let r1 = client.execute_with_governance("api.call", None);
        assert!(r1.allowed);
        let r2 = client.execute_with_governance("api.call", None);
        assert!(r2.allowed);
        let r3 = client.execute_with_governance("api.call", None);
        assert!(!r3.allowed);
        assert!(matches!(r3.decision, PolicyDecision::RateLimited { .. }));
    }

    #[test]
    fn test_client_identity_did_is_correct() {
        let client = AgentMeshClient::new("my-agent-42").unwrap();
        assert_eq!(client.identity.did, "did:agentmesh:my-agent-42");
    }

    #[test]
    fn test_audit_chain_integrity_after_mixed_allow_deny() {
        let yaml = r#"
version: "1.0"
agent: test
policies:
  - name: gate
    type: capability
    allowed_actions:
      - "safe.*"
    denied_actions:
      - "bad.*"
"#;
        let opts = ClientOptions {
            policy_yaml: Some(yaml.to_string()),
            ..Default::default()
        };
        let client = AgentMeshClient::with_options("mixed-test", opts).unwrap();
        let r1 = client.execute_with_governance("safe.read", None);
        assert!(r1.allowed);
        let r2 = client.execute_with_governance("bad.delete", None);
        assert!(!r2.allowed);
        let r3 = client.execute_with_governance("safe.write", None);
        assert!(r3.allowed);

        assert!(client.audit.verify());
        assert_eq!(client.audit.entries().len(), 3);

        let entries = client.audit.entries();
        assert_eq!(entries[0].decision, "allow");
        assert_eq!(entries[1].decision, "deny");
        assert_eq!(entries[2].decision, "allow");
    }
}
