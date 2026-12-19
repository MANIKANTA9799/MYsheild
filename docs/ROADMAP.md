# Roadmap

| Phase | Scope | Status |
| --- | --- | --- |
| 0 | Packaging, tooling, design and CI | Complete |
| 1 | Local stdio gateway and trusted mock integration | Initial acceptance verified |
| 2 | Policy, approvals and durable state | Local scopes, approvals, limits and proposals implemented |
| 3 | Task contracts and revisions | Local opt-in enforcement implemented |
| 4 | Privacy and risk-based inspection | Local heuristics and synthetic evaluation implemented |
| 5 | Coverage inventory and dashboard | Static reports implemented; authenticated React administration remains open |
| 6 | Security Lab | Synthetic regression, policy comparison and detector evaluation implemented |
| 7 | Visual data flow | Audit correlation and opt-in session exposure implemented; persistent retention and cross-session tracking remain open |
| 8 | Additional transports and isolation | Executable pinning and stdio client helper implemented; HTTP authentication and OS isolation remain open |
| 9 | Enterprise capabilities | Deferred pending local validation and owner approval |

The local validation commands and release gates are in [RELEASE.md](RELEASE.md). Each remaining phase needs its own acceptance tests. Local test success does not establish production security.
