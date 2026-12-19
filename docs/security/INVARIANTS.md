# Security invariant evidence

| Invariant | Enforcement point | Test evidence | Remaining risk |
| --- | --- | --- | --- |
| Mandatory denial wins | Policy evaluator | `test_hard_deny_overrides_grant` | Gateway dispatch is not wired yet |
| Unknown tools and risks cannot be allowed | Policy evaluator | `test_empty_policy_denies`, `test_non_read_operations_cannot_be_allowed` | Trusted classification and registry still needed |
| Grants bind identity, session, tool and resource | Policy evaluator | `test_scope_and_server_identity_are_exact` | Canonical resource derivation remains to be implemented |
| Changed definitions invalidate grants | Policy evaluator | `test_changed_fingerprint_invalidates_grant`, `test_changed_risk_invalidates_grant` | Fingerprint generation and dispatch rechecks remain pending |
| Expired grants cannot authorize | Policy evaluator | `test_expiry_is_exclusive` | Trusted clock and dispatch integration remain pending |
| Writes cannot be directly allowed | Policy evaluator | `test_non_read_operations_cannot_be_allowed` | Trusted approval service is not implemented |
