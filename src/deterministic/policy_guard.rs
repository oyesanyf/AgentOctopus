use crate::core::types::{OctopusSecurityError, StrategicDirective, VerifiedInvoiceArtifact};

/// Pre-execution declarative policy engine operating outside the model context.
#[derive(Debug, Clone)]
pub struct PolicyGuard {
    pub max_amount_cents: u64,
    pub allowed_source_prefixes: Vec<String>,
    pub max_steps_permitted: usize,
    pub required_currency: String,
}

impl Default for PolicyGuard {
    fn default() -> Self {
        Self {
            max_amount_cents: 10_000_000, // $100,000.00 limit
            allowed_source_prefixes: vec![
                "s3://invoices/".to_string(),
                "https://www.google.com/".to_string(),
                "https://google.com/".to_string(),
                "s3://accounting/".to_string(),
            ],
            max_steps_permitted: 5,
            required_currency: "USD".to_string(),
        }
    }
}

impl PolicyGuard {
    pub fn new(
        max_amount_cents: u64,
        allowed_source_prefixes: Vec<String>,
        max_steps_permitted: usize,
    ) -> Self {
        Self {
            max_amount_cents,
            allowed_source_prefixes,
            max_steps_permitted,
            required_currency: "USD".to_string(),
        }
    }

    /// Pure deterministic step-budget bound predicate (Kani-verifiable without float formatting).
    #[must_use]
    pub const fn is_within_step_budget(requested_steps: usize, max_steps_permitted: usize) -> bool {
        requested_steps <= max_steps_permitted
    }

    /// Pure deterministic spending-ceiling predicate (Kani-verifiable without float formatting).
    #[must_use]
    pub const fn is_within_amount_cap(amount_cents: u64, max_amount_cents: u64) -> bool {
        amount_cents <= max_amount_cents
    }

    /// Pure deterministic 32-byte hex Merkle root length predicate.
    #[must_use]
    pub const fn has_valid_merkle_root_len(merkle_root_len: usize) -> bool {
        merkle_root_len == 64
    }

    /// Enforces pre-execution policy on incoming high-level directives.
    pub fn enforce_directive(
        &self,
        directive: &StrategicDirective,
    ) -> Result<(), OctopusSecurityError> {
        // 1. Step budget policy check
        if !Self::is_within_step_budget(directive.max_step_budget, self.max_steps_permitted) {
            return Err(OctopusSecurityError::DeterministicLayerViolation(format!(
                "Requested step budget ({}) exceeds maximum allowable policy limit ({})",
                directive.max_step_budget, self.max_steps_permitted
            )));
        }

        // 2. Source URI allowlist check
        let is_allowed = self
            .allowed_source_prefixes
            .iter()
            .any(|prefix| directive.source_uri.starts_with(prefix));

        if !is_allowed {
            return Err(OctopusSecurityError::DeterministicLayerViolation(format!(
                "Directive source_uri '{}' violates allowable policy prefixes",
                directive.source_uri
            )));
        }

        Ok(())
    }

    /// Enforces post-extraction invariants on verified financial artifacts before commit.
    pub fn enforce_artifact(
        &self,
        artifact: &VerifiedInvoiceArtifact,
    ) -> Result<(), OctopusSecurityError> {
        // 1. Financial amount cap
        if !Self::is_within_amount_cap(artifact.amount_cents, self.max_amount_cents) {
            return Err(OctopusSecurityError::DeterministicLayerViolation(format!(
                "Invoice amount (${:.2}) violates hard policy spending ceiling (${:.2})",
                artifact.amount_cents as f64 / 100.0,
                self.max_amount_cents as f64 / 100.0
            )));
        }

        // 2. Currency assertion
        if artifact.currency != self.required_currency {
            return Err(OctopusSecurityError::DeterministicLayerViolation(format!(
                "Currency '{}' violates required policy currency '{}'",
                artifact.currency, self.required_currency
            )));
        }

        // 3. Merkle root integrity check
        if !Self::has_valid_merkle_root_len(artifact.merkle_root.len()) {
            return Err(OctopusSecurityError::DeterministicLayerViolation(
                "Missing or non-conforming 32-byte Merkle root on verified artifact".to_string(),
            ));
        }

        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn verify_policy_guard_cap_invariants() {
        let requested_steps: usize = kani::any();
        let max_steps: usize = kani::any();
        let amount_cents: u64 = kani::any();
        let max_amount_cents: u64 = kani::any();
        let merkle_len: usize = kani::any();

        let step_ok = PolicyGuard::is_within_step_budget(requested_steps, max_steps);
        assert!(step_ok == (requested_steps <= max_steps));
        if requested_steps > max_steps {
            assert!(!step_ok);
        }

        let amount_ok = PolicyGuard::is_within_amount_cap(amount_cents, max_amount_cents);
        assert!(amount_ok == (amount_cents <= max_amount_cents));
        if amount_cents > max_amount_cents {
            assert!(!amount_ok);
        }

        let merkle_ok = PolicyGuard::has_valid_merkle_root_len(merkle_len);
        assert!(merkle_ok == (merkle_len == 64));
    }
}
