---
applyTo: "**"
description: "Apply Siemens ST011 secure software development rules across this workspace for all coding and review tasks."
---

# ST011 Security Baseline (Workspace)

Use these secure-coding requirements for all code generation, edits, and reviews in this repository:

- Enforce secure defaults and deny-by-default behavior.
- Never add hidden functionality, undocumented debug backdoors, or hard-coded credentials.
- Use trusted framework features for security controls instead of custom crypto or custom auth logic.
- Validate all untrusted input server-side with allowlists where practical.
- Use parameterized/prepared statements for data access.
- Do not disclose sensitive internals in user-facing errors.
- Log security-relevant events, but never log credentials or secrets.
- Protect credentials, tokens, and cryptographic keys using secure secret storage.
- Use TLS and validated certificates for data in transit.
- Perform authentication and authorization checks server-side for every non-public resource.
- Set secure cookie attributes for sensitive cookies (`secure`, `httpOnly`) and avoid sensitive data in URLs.
- Prevent path traversal by validating and normalizing paths from untrusted input.
- Prefer vetted third-party dependencies, trusted package sources, and vulnerability management.

When a request conflicts with these rules, do not implement the insecure part. Explain the violated ST011 rule and provide a compliant alternative.
