# ADR-005 — Code-source access and scanned-code protection

- **Status:** Accepted
- **Date:** 2026-12-03

## Context
Three code sources (localhost, GitHub, Azure DevOps). Tokens must never be stored, logged or shown. Scanned code must not be kept longer than needed. Background workers must not receive user tokens.

## Decision
| Source | Who fetches | Credential | Path into scanner |
|--------|-------------|------------|-------------------|
| Azure DevOps | Web process, during the user request | Entra delegated token for ADO from the session (preferred). Fallback: service PAT (Code Read) in Key Vault, Admin-enabled | Zip via Git Items API → `code-staging` blob → queue msg (no token) → worker |
| GitHub | Web process | GitHub App installation token (minted, ≤ 1 h, not persisted) or user OAuth token from session | Zipball → blob → queue → worker |
| Localhost | Developer machine | Developer's own Entra login (device code) for upload | `rgsec scan <path>` runs the engine locally and uploads results only. Code never leaves the machine |
| Localhost (dev mode only) | Server | none | Folder under `SCAN_LOCAL_ROOT` allowlist, `realpath` + prefix check, no symlink following |

Protections:
- Blob container `code-staging` is private, encrypted at rest, with a lifecycle delete after 1 day as a safety net. The worker deletes the blob and the temp directory in `finally`.
- Extraction guards: zip-slip (normalised path must stay under the temp root), no symlinks, max 500 MB uncompressed, max 50k files, skip binaries > 1 MB.
- Snippets: max 160 chars, secrets masked (`****` keeping the first 4 chars), stored only for findings.
- Input validation: `kind ∈ {local, github, azure}`. GitHub ref `^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$` or `https://github.com/...`. ADO URL host must be `dev.azure.com` or `*.visualstudio.com`. Branch `^[A-Za-z0-9._/-]{1,200}$` and no `..`.

## Consequences
- ✅ Tokens never cross a process or storage boundary. Workers stay token-free.
- ✅ Localhost scanning works even when the product is hosted in Azure.
- ⚠️ Very large repos are fetched synchronously in the request. Mitigation: stream to blob, return `202` early, cap size. Backlog: let the worker fetch via a GitHub App installation token minted in the worker (no user token needed).
