# Security invariant evidence

| Invariant | Enforcement point | Test evidence | Remaining risk |
| --- | --- | --- | --- |
| Mandatory denial wins | Policy evaluator | `test_hard_deny_overrides_grant` | Gateway dispatch is not wired yet |
| Unknown tools and risks cannot be allowed | Policy evaluator | `test_empty_policy_denies`, `test_non_read_operations_cannot_be_allowed` | Trusted classification and registry still needed |
| Grants bind identity, session, tool and resource | Policy evaluator | `test_scope_and_server_identity_are_exact` | Canonical resource derivation remains to be implemented |
| Changed definitions invalidate grants | Policy evaluator | `test_changed_fingerprint_invalidates_grant`, `test_changed_risk_invalidates_grant` | Fingerprint generation and dispatch rechecks remain pending |
| Expired grants cannot authorize | Policy evaluator | `test_expiry_is_exclusive` | Trusted clock and dispatch integration remain pending |
| Writes cannot be directly allowed | Policy evaluator | `test_non_read_operations_cannot_be_allowed` | Trusted approval service is not implemented |

## Stdio gateway evidence

| Invariant | Enforcement | Integration evidence | Remaining risk |
| --- | --- | --- | --- |
| Denied calls never dispatch | Gateway policy gate | `test_stdio_authorization_and_private_audit` | Direct routes bypass the gateway |
| Observed drift suspends grants | Gateway registry snapshot | `test_observed_drift_stays_suspended_after_reversion` | Suspension is in memory |
| Audit failure blocks dispatch | Pre-dispatch audit append | `test_audit_failure_blocks_dispatch` | Local administrators can alter audit files |
| Lost responses do not trigger retries | Gateway timeout handling | `test_timeout_records_unknown_without_retry` | Upstream side effects can already have occurred |
| Audit excludes raw arguments and results | Metadata-only audit event | `test_stdio_authorization_and_private_audit` | Metadata may still be sensitive |

## Approval store evidence

| Invariant | Enforcement | Test evidence | Remaining risk |
| --- | --- | --- | --- |
| Approval matches the exact request | Versioned keyed binding | `test_changed_request_cannot_consume` | Trusted key provisioning remains pending |
| Approval can be consumed once | SQLite immediate transaction | `test_concurrent_consumption_has_one_winner`, `test_consumption_is_single_use_across_restart` | Database rollback by a local administrator can restore state |
| Expired or revoked approvals cannot be used | Transactional state checks | `test_expiry_revocation_and_wrong_key` | Callers must supply a trusted clock |

## Gateway approval evidence

| Invariant | Enforcement | Test evidence | Remaining risk |
| --- | --- | --- | --- |
| Mandatory denial wins over approval | Policy gate before consumption | `test_mandatory_deny_blocks_approval` | Local configuration must be trusted |
| Exact approval dispatches once | Bound SQLite consumption | `test_trusted_approval_dispatches_once`, `test_matching_consumption_is_atomic_and_scoped` | Same-user processes can control local state |
| Noninteractive grant is rejected | Administrator CLI terminal check | `test_approval_requires_interactive_terminal` | Terminal checks cannot prove human presence |

## Task contract evidence

| Invariant | Enforcement | Test evidence | Remaining risk |
| --- | --- | --- | --- |
| Task scope intersects current ceiling | Contract authorization | `test_scope_intersects_current_ceiling_and_identity` | Gateway integration remains pending |
| Expansion requires current revision | SQLite transaction | `test_concurrent_expansions_have_one_winner` | Trusted administrative review is not yet connected |
| Revoked tasks cannot authorize | Latest-state lookup | `test_authorize_reads_current_revocation_and_revision` | Revocation cannot undo dispatched work |
| Raw resource values are excluded | Keyed scope binding | `test_expansion_preserves_identity_and_history` | Identity and purpose metadata remain local |

## Gateway task enforcement

| Invariant | Enforcement | Test evidence | Remaining risk |
| --- | --- | --- | --- |
| Calls require the active task scope in task mode | Gateway dispatch check | `test_task_scope_expansion_and_approval_revision` | Task mode is opt-in |
| Expansion invalidates old approvals | Task ID and revision in approval binding | `test_task_scope_expansion_and_approval_revision` | Revocation cannot undo dispatched work |
| Revocation blocks subsequent calls | Latest task lookup before dispatch | `test_task_scope_expansion_and_approval_revision` | Same-user processes can control local state |

## Inspection evidence

| Invariant | Enforcement | Test evidence | Remaining risk |
| --- | --- | --- | --- |
| Synthetic marker requests never dispatch | Local request inspection | `test_synthetic_secret_is_blocked_at_both_boundaries` | Encoded or unknown secrets can pass |
| Blocked responses never reach the client | Local response inspection | `test_synthetic_secret_is_blocked_at_both_boundaries` | Upstream actions may already have occurred |
| Inspection failures block the boundary | Gateway inspection gate | `test_inspection_failure_blocks_the_boundary` | Transport decoding precedes inspection |
| Unsupported modalities are rejected | Response inspection | `test_response_inspection_covers_metadata_and_split_text` | No image or audio analysis is implemented |
