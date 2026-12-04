---
description: "Scaffold or regenerate the lint-stage.yml and supporting security assets for this project. Use when: generate lint stage, create lint pipeline, add security checks to pipeline, regenerate lint, add gitleaks, add OWASP checks."
agent: "agent"
tools: [read, edit, search]
argument-hint: "Describe any non-standard paths or stack details (optional — agent auto-detects)"
---

# Generate Lint Stage — SmartAPI Baseline

Scaffold the complete lint pipeline stage for this project. Adapt paths from the actual workspace structure.

## What to do

### 1. Discover (do not ask questions you can answer by reading files)

Search the workspace for:
- `angular.json` or `package.json` with `@angular/core` → Angular frontend
- `*.csproj` (read `TargetFramework`) → .NET version
- `*.tf` files → Terraform IaC; note the root TF directory
- Existing `pipelines/templates/scripts/` → which security scripts are already present
- Existing `pipelines/templates/stages/lint-stage.yml` → current state

### 2. Confirm with user

Present what you found. Ask only for info you could not detect:
- Paths that were ambiguous
- Whether to overwrite an existing `lint-stage.yml`

### 3. Generate or update `pipelines/templates/stages/lint-stage.yml`

If `.github/instructions/lint-pipeline.instructions.md` does not exist or cannot be read, stop and tell the user: "lint-pipeline.instructions.md not found — this file is required before generation can proceed."

Otherwise, follow `.github/instructions/lint-pipeline.instructions.md` exactly.
Omit Angular steps if no Angular was found; omit .NET steps if no .NET was found; omit Terraform steps if no Terraform was found.

### 4. Ensure security scripts exist in `pipelines/templates/scripts/`

Check for each script. This repository's `pipelines/templates/scripts/` folder is the source of truth. If a script is missing, regenerate it based on its documented purpose below and inform the user it was regenerated.

Required scripts:
- `sfera-st011-checks.sh` — SFERA ST011 Terraform grep checks
- `owasp-top10-checks.sh` — OWASP A01–A10 static analysis across Terraform, C#, Angular
- `gitleaks-scan.sh` — gitleaks secret scan with checksum verification
- `conftest-policy-check.sh` — OPA/Conftest Rego policy runner with checksum verification

### 5. Ensure `<TF_DIR>/policies/main.rego` exists

If Terraform is present and the file is missing, generate a minimal OPA/Conftest policy stub based on the checks in `pipelines/templates/scripts/conftest-policy-check.sh` and inform the user it must be reviewed against the SmartAPI baseline.

### 6. Ensure `<TF_DIR>/sentinel/` exists

If Terraform is present and the directory is missing, generate minimal `sentinel.hcl` and `main.sentinel` stubs and inform the user they must be reviewed against the SmartAPI baseline before use.

### 7. Ensure `.gitleaks.toml` exists at the repo root

If missing, create it: extend the default ruleset; allowlist Terraform variable interpolations (`${var.*}`), Key Vault references (`@Microsoft.KeyVault(`), and build artifact paths.

### 8. Print a completion checklist

```
✓/✗  pipelines/templates/stages/lint-stage.yml
✓/✗  pipelines/templates/scripts/sfera-st011-checks.sh
✓/✗  pipelines/templates/scripts/owasp-top10-checks.sh
✓/✗  pipelines/templates/scripts/gitleaks-scan.sh
✓/✗  pipelines/templates/scripts/conftest-policy-check.sh
✓/✗  <TF_DIR>/policies/main.rego
✓/✗  <TF_DIR>/sentinel/sentinel.hcl + main.sentinel
✓/✗  .gitleaks.toml

Next steps:
  → Reference lint_stage in your root azure-pipelines.yml via a template step
  → For HCP Terraform / TFE: connect <TF_DIR>/sentinel/ as a Policy Set in workspace settings
```
