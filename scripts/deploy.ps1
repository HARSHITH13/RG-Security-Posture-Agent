<#
.SYNOPSIS
  One-command deploy for rgsec (Phase 0: infrastructure skeleton only).
.EXAMPLE
  ./scripts/deploy.ps1 -Env dev -SubscriptionId <guid>
#>
[CmdletBinding()]
param(
    [ValidateSet('dev', 'test', 'prod')] [string] $Env = 'dev',
    [Parameter(Mandatory = $true)] [ValidatePattern('^[0-9a-fA-F-]{36}$')] [string] $SubscriptionId,
    [string] $Location = 'westeurope'
)
$ErrorActionPreference = 'Stop'
$tfDir = Join-Path $PSScriptRoot '..\terraform_prj'

foreach ($tool in 'az', 'terraform') {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "$tool is required on PATH" }
}
az account show --only-show-errors | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Run az login first' }
az account set --subscription $SubscriptionId

Push-Location $tfDir
try {
    terraform init -input=false
    if ($LASTEXITCODE -ne 0) { throw 'terraform init failed' }
    terraform plan -input=false -out=tfplan -var "subscription_id=$SubscriptionId" -var "env=$Env" -var "location=$Location"
    if ($LASTEXITCODE -ne 0) { throw 'terraform plan failed' }
    terraform apply -input=false tfplan
    if ($LASTEXITCODE -ne 0) { throw 'terraform apply failed' }
    terraform output -json | ConvertFrom-Json | Select-Object resource_group_name, key_vault_uri | Format-List
}
finally {
    Remove-Item -ErrorAction SilentlyContinue tfplan
    Pop-Location
}
# Phase 2+: az acr build, alembic upgrade (one-off container) and app restart are appended here.
