---
applyTo: "pipelines/**/*.yml"
description: "Use when creating or modifying Azure DevOps pipeline YAML files. Enforces the SmartAPI lint stage structure: ST011 IaC checks, OWASP Top 10, gitleaks secret scanning, and OPA/Conftest Terraform policy checks."
---

# SmartAPI Lint Pipeline Conventions

## Step naming convention
Format: `Category: Description (Tool if needed)`

| Prefix | Use for |
|--------|---------|
| `Setup:` | Tool installation — NodeTool, UseDotNet, TerraformInstaller |
| `Install:` | Dependency installation — npm ci, pip install |
| `ESLint:` | JavaScript / TypeScript linting |
| `Code Style:` | Format checks — dotnet format, terraform fmt |
| `Validate:` | Config validation — terraform validate |
| `Security:` | Security scans — SFERA ST011, OWASP, gitleaks |
| `Policy:` | IaC policy checks — OPA / Conftest |
| `Publish:` | Artifact publishing |

## Required parameters in every lint-stage.yml

```yaml
parameters:
  - name: terraform_version
    type: string
    default: "1.3.4"
  - name: gitleaks_version
    type: string
    default: "8.21.2"
  - name: conftest_version
    type: string
    default: "0.56.0"
```

## Mandatory security step order (after all format / validate steps)

1. `Security: SFERA ST011 IaC checks` → `sfera-st011-checks.sh <TF_DIR> <REPORT>`
2. `Security: OWASP Top 10 checks` → `owasp-top10-checks.sh <TF_DIR> <SRC_DIR> <REPORT>`
3. `Security: Secret scanning (gitleaks)` → `gitleaks-scan.sh <SOURCE_DIR> <REPORT>`
4. `Policy: Terraform IaC checks (OPA / Conftest)` → `conftest-policy-check.sh <TF_DIR> <REPORT>`

## Rules that must never be violated

- `continueOnError` must be `false` (or omitted) on every security/policy step.
- Security logic must never be inlined — always delegate to scripts in `pipelines/templates/scripts/`.
- Use `bash` task type, not `script` or PowerShell, for all security scripts. If an existing step uses `script` or PowerShell for a security script, replace the task type with `bash` and preserve all other inputs unchanged.
- Create the report directory as a dedicated `bash` step with displayName "Setup: Create security report directory" immediately before the first security step, using `mkdir -p $(Build.ArtifactStagingDirectory)/security`.
- The `PublishBuildArtifacts@1` step must have `condition: always()` and be the final step.

## Mandatory final step

```yaml
- task: PublishBuildArtifacts@1
  displayName: "Publish: security vulnerability reports"
  condition: always()
  inputs:
    pathToPublish: "$(Build.ArtifactStagingDirectory)/security"
    artifactName: "security-reports"
```

## Script signatures (call exactly as shown)

```
sfera-st011-checks.sh    <TF_DIR>  <REPORT_FILE>
owasp-top10-checks.sh   <TF_DIR>  <SRC_DIR>  <REPORT_FILE>
gitleaks-scan.sh         <SOURCE_DIR>  <REPORT_FILE>
conftest-policy-check.sh <TF_DIR>  <REPORT_FILE>
```

Placeholder-to-pipeline-variable mapping:

| Placeholder | Pipeline variable |
|-------------|-------------------|
| `<TF_DIR>` | `$(System.DefaultWorkingDirectory)/terraform_prj` |
| `<SRC_DIR>` | `$(System.DefaultWorkingDirectory)` |
| `<SOURCE_DIR>` | `$(System.DefaultWorkingDirectory)` |
| `<REPORT_FILE>` (sfera-st011-checks.sh) | `$(Build.ArtifactStagingDirectory)/security/sfera-st011.json` |
| `<REPORT_FILE>` (owasp-top10-checks.sh) | `$(Build.ArtifactStagingDirectory)/security/owasp-top10.json` |
| `<REPORT_FILE>` (gitleaks-scan.sh) | `$(Build.ArtifactStagingDirectory)/security/gitleaks.json` |
| `<REPORT_FILE>` (conftest-policy-check.sh) | `$(Build.ArtifactStagingDirectory)/security/conftest.json` |

Version env vars for gitleaks and conftest scripts are injected under the `bash` task's `env:` key:
```yaml
- task: Bash@3
  env:
    GITLEAKS_VERSION: "${{ parameters.gitleaks_version }}"
  inputs:
    filePath: "pipelines/templates/scripts/gitleaks-scan.sh"

- task: Bash@3
  env:
    CONFTEST_VERSION: "${{ parameters.conftest_version }}"
  inputs:
    filePath: "pipelines/templates/scripts/conftest-policy-check.sh"
```

## Asset locations (this project)

| Asset | Path |
|-------|------|
| Security scripts | `pipelines/templates/scripts/` |
| OPA Rego policies | `terraform_prj/policies/main.rego` |
| Sentinel policies | `terraform_prj/sentinel/main.sentinel` |
| Sentinel config | `terraform_prj/sentinel/sentinel.hcl` |
| Gitleaks config | `.gitleaks.toml` (repo root) |
