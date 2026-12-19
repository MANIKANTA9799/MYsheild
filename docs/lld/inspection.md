# Local content inspection

## Status

A deterministic inspector runs on each mediated document request and response. It makes no network calls and cannot grant authority.

## Rules

| Rule | Detection |
| --- | --- |
| `synthetic_secret` | Synthetic test markers |
| `github_token` | Selected GitHub token prefixes followed by at least 36 token characters |
| `aws_access_key_id` | Uppercase access key ID shapes beginning with AKIA or ASIA |
| `private_key_header` | Common PEM and OpenSSH private-key headers |

These are local format heuristics. The AWS rule recognizes an identifier, which alone does not authenticate. Matching values are never validated with a provider. Examples and documentation containing matching shapes can be blocked.

## Boundaries

The request check covers the exact document argument forwarded downstream. A match or inspection failure blocks dispatch. The response check covers text, structured content and metadata before returning the result. Text blocks are joined for a second scan. A match, unsupported content type or inspection failure rejects the complete response.

The inspector limits nesting, visited values and text length. Response size is checked after SDK decoding. Transport buffers and decoding memory remain outside that limit.

## Failure and audit

Audit records contain stable, allowlisted rule names and outcomes. Matched values and raw payloads are excluded. A blocked response follows an upstream dispatch, so side effects may already have occurred. No automatic retry is performed.

## Limits

Rules can miss changed formats, encoded values, fragments across unrelated fields, unrecognized credentials and personal data. They do not detect prompt injection. Image, audio and embedded resource content is rejected because this inspector cannot inspect those modalities.

Future detectors need explicit policies and evaluation data. Optional model inspection cannot grant authority or override a mandatory denial.

## References

- [GitHub token formats](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github)
- [AWS access key identifiers](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetAccessKeyInfo.html)
- [OWASP sensitive information disclosure guidance](https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/)
