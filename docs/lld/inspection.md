# Local content inspection

## Status

A deterministic inspector runs on every mediated document request and response. It detects the synthetic marker pattern `MS_TEST_SECRET_[A-Za-z0-9]{8,64}`. It performs no network calls and makes no authorization decisions.

## Boundaries

The request check covers the exact document argument forwarded to the downstream tool. A match or inspection failure blocks dispatch. The response check covers text, structured content and metadata before returning the result to the client. Text blocks are also joined for a second scan. A match, unsupported content type or inspection failure rejects the complete response.

The inspector limits nesting, visited values and text length. Response size is checked after SDK decoding. Transport buffers and decoding memory remain outside that limit.

## Failure and audit

Audit records contain a stable inspection reason and outcome. They exclude matched text and raw payloads. A blocked response follows an upstream dispatch, so side effects may already have occurred. No automatic retry is performed.

## Limits

This rule is for synthetic testing. It does not identify arbitrary credentials, personal data, encoded secrets, fragmented values across unrelated fields or prompt injection. Image, audio and embedded resource content is rejected because this inspector cannot inspect those modalities.

Future detectors need explicit policies, evaluation data and bounded execution. Optional model inspection cannot grant authority or override a mandatory denial.

## References

[OWASP sensitive information disclosure guidance](https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/) identifies tool arguments, retrieved content and logs as disclosure surfaces.
