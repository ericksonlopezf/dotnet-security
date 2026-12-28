# Copyright (c) Erickson Lopez. MIT License.
<#
.SYNOPSIS
    Detects which packages are affected by a Git diff (e.g. Pull Request vs main).
.DESCRIPTION
    Analyzes changed files between a base commit and head commit.
    Categorizes changes to determine:
    1. Whether production C# code or tests were modified (skipping Stryker if docs-only).
    2. Which specific package(s) were modified, building a targeted matrix for Stryker.
.PARAMETER BaseRef
    Base git reference (default: "origin/main").
.PARAMETER HeadRef
    Head git reference (default: "HEAD").
.PARAMETER RunAll
    Forces inclusion of all packages regardless of git diff (useful for main push, schedule, or manual release).
#>

[CmdletBinding()]
param (
    [string]$BaseRef = "origin/main",
    [string]$HeadRef = "HEAD",
    [switch]$RunAll,
    [string]$RunAllMode = "false"
)

$ErrorActionPreference = "Stop"

$shouldRunAll = $RunAll.IsPresent -or ($RunAllMode -eq "true" -or $RunAllMode -eq "True" -or $RunAllMode -eq "1" -or $RunAllMode -eq "all")

$packageMap = [ordered]@{
    "Core" = @{
        patterns = @("src/EricksonLopez.Security/", "tests/EricksonLopez.Security.Tests/")
        config = "stryker-config.json"
        outputDir = "StrykerOutput/core"
        artifact = "stryker-report-core"
    }
    "Abstractions" = @{
        patterns = @("src/EricksonLopez.Security.Abstractions/", "tests/EricksonLopez.Security.Abstractions.Tests/")
        config = "stryker-abstractions-config.json"
        outputDir = "StrykerOutput/abstractions"
        artifact = "stryker-report-abstractions"
    }
    "Analyzers" = @{
        patterns = @("src/EricksonLopez.Security.Analyzers/", "tests/EricksonLopez.Security.Analyzers.Tests/")
        config = "stryker-analyzers-config.json"
        outputDir = "StrykerOutput/analyzers"
        artifact = "stryker-report-analyzers"
    }
    "AspNetCore" = @{
        patterns = @("src/EricksonLopez.Security.AspNetCore/", "tests/EricksonLopez.Security.AspNetCore.Tests/")
        config = "stryker-aspnetcore-config.json"
        outputDir = "StrykerOutput/aspnetcore"
        artifact = "stryker-report-aspnetcore"
    }
    "Aws" = @{
        patterns = @("src/EricksonLopez.Security.Aws/", "tests/EricksonLopez.Security.Aws.Tests/")
        config = "stryker-aws-config.json"
        outputDir = "StrykerOutput/aws"
        artifact = "stryker-report-aws"
    }
    "Azure" = @{
        patterns = @("src/EricksonLopez.Security.Azure/", "tests/EricksonLopez.Security.Azure.Tests/")
        config = "stryker-azure-config.json"
        outputDir = "StrykerOutput/azure"
        artifact = "stryker-report-azure"
    }
    "Cryptography" = @{
        patterns = @("src/EricksonLopez.Security.Cryptography/", "tests/EricksonLopez.Security.Cryptography.Tests/")
        config = "stryker-cryptography-config.json"
        outputDir = "StrykerOutput/cryptography"
        artifact = "stryker-report-cryptography"
    }
    "CryptographyPkcs11" = @{
        patterns = @("src/EricksonLopez.Security.Cryptography.Pkcs11/", "tests/EricksonLopez.Security.Cryptography.Pkcs11.Tests/")
        config = "stryker-cryptography-pkcs11-config.json"
        outputDir = "StrykerOutput/cryptographypkcs11"
        artifact = "stryker-report-cryptographypkcs11"
    }
    "CryptographyXmlDSig" = @{
        patterns = @("src/EricksonLopez.Security.Cryptography.XmlDSig/", "tests/EricksonLopez.Security.Cryptography.XmlDSig.Tests/")
        config = "stryker-cryptography-xmldsig-config.json"
        outputDir = "StrykerOutput/cryptographyxmldsig"
        artifact = "stryker-report-cryptographyxmldsig"
    }
    "GoogleCloud" = @{
        patterns = @("src/EricksonLopez.Security.GoogleCloud/", "tests/EricksonLopez.Security.GoogleCloud.Tests/")
        config = "stryker-googlecloud-config.json"
        outputDir = "StrykerOutput/googlecloud"
        artifact = "stryker-report-googlecloud"
    }
    "HashiCorpVault" = @{
        patterns = @("src/EricksonLopez.Security.HashiCorpVault/", "tests/EricksonLopez.Security.HashiCorpVault.Tests/")
        config = "stryker-hashicorpvault-config.json"
        outputDir = "StrykerOutput/hashicorpvault"
        artifact = "stryker-report-hashicorpvault"
    }
    "Mediator" = @{
        patterns = @("src/EricksonLopez.Security.Mediator/", "tests/EricksonLopez.Security.Mediator.Tests/")
        config = "stryker-mediator-config.json"
        outputDir = "StrykerOutput/mediator"
        artifact = "stryker-report-mediator"
    }
    "Mfa" = @{
        patterns = @("src/EricksonLopez.Security.Mfa/", "tests/EricksonLopez.Security.Mfa.Tests/")
        config = "stryker-mfa-config.json"
        outputDir = "StrykerOutput/mfa"
        artifact = "stryker-report-mfa"
    }
    "Network" = @{
        patterns = @("src/EricksonLopez.Security.Network/", "tests/EricksonLopez.Security.Network.Tests/")
        config = "stryker-network-config.json"
        outputDir = "StrykerOutput/network"
        artifact = "stryker-report-network"
    }
    "OpenTelemetry" = @{
        patterns = @("src/EricksonLopez.Security.OpenTelemetry/", "tests/EricksonLopez.Security.OpenTelemetry.Tests/")
        config = "stryker-opentelemetry-config.json"
        outputDir = "StrykerOutput/opentelemetry"
        artifact = "stryker-report-opentelemetry"
    }
    "Pki" = @{
        patterns = @("src/EricksonLopez.Security.Pki/", "tests/EricksonLopez.Security.Pki.Tests/")
        config = "stryker-pki-config.json"
        outputDir = "StrykerOutput/pki"
        artifact = "stryker-report-pki"
    }
    "PrivacyHibp" = @{
        patterns = @("src/EricksonLopez.Security.Privacy.Hibp/", "tests/EricksonLopez.Security.Privacy.Hibp.Tests/")
        config = "stryker-privacy-hibp-config.json"
        outputDir = "StrykerOutput/privacyhibp"
        artifact = "stryker-report-privacyhibp"
    }
    "Saml2" = @{
        patterns = @("src/EricksonLopez.Security.Saml2/", "tests/EricksonLopez.Security.Saml2.Tests/")
        config = "stryker-saml2-config.json"
        outputDir = "StrykerOutput/saml2"
        artifact = "stryker-report-saml2"
    }
    "WebAuthnFido2" = @{
        patterns = @("src/EricksonLopez.Security.WebAuthn.Fido2/", "tests/EricksonLopez.Security.WebAuthn.Fido2.Tests/")
        config = "stryker-webauthn-fido2-config.json"
        outputDir = "StrykerOutput/webauthnfido2"
        artifact = "stryker-report-webauthnfido2"
    }
    "WebAuthnFido2Mds3" = @{
        patterns = @("src/EricksonLopez.Security.WebAuthn.Fido2.Mds3/", "tests/EricksonLopez.Security.WebAuthn.Fido2.Mds3.Tests/")
        config = "stryker-webauthn-fido2-mds3-config.json"
        outputDir = "StrykerOutput/webauthnfido2mds3"
        artifact = "stryker-report-webauthnfido2mds3"
    }
    "Testing" = @{
        patterns = @("src/EricksonLopez.Security.Testing/", "tests/EricksonLopez.Security.Testing.Tests/")
        config = "stryker-testing-config.json"
        outputDir = "StrykerOutput/testing"
        artifact = "stryker-report-testing"
    }
    "ZeroTrust" = @{
        patterns = @("src/EricksonLopez.Security.ZeroTrust/", "tests/EricksonLopez.Security.ZeroTrust.Tests/")
        config = "stryker-zerotrust-config.json"
        outputDir = "StrykerOutput/zerotrust"
        artifact = "stryker-report-zerotrust"
    }
    "ZeroTrustPostgreSql" = @{
        patterns = @("src/EricksonLopez.Security.ZeroTrust.PostgreSql/", "tests/EricksonLopez.Security.ZeroTrust.PostgreSql.Tests/")
        config = "stryker-zerotrust-postgresql-config.json"
        outputDir = "StrykerOutput/zerotrust-postgresql"
        artifact = "stryker-report-zerotrust-postgresql"
    }
}

$globalTriggers = @("Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props", "EricksonLopez.Security.slnx", ".editorconfig")

$hasCodeChanges = $false
$allAffected = $false
$affectedPackages = [System.Collections.Generic.HashSet[string]]::new()

if ($shouldRunAll) {
    Write-Host "Forced RunAll mode enabled: running Stryker across all $($packageMap.Count) packages." -ForegroundColor Cyan
    $hasCodeChanges = $true
    $allAffected = $true
    foreach ($pkg in $packageMap.Keys) {
        [void]$affectedPackages.Add($pkg)
    }
} else {
    $changedFiles = @()
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"

    try {
        $rawOutput = git diff --name-only "$BaseRef...$HeadRef" 2>&1
        $changedFiles = @($rawOutput | Where-Object { $_ -is [string] -and $_ -notmatch '^(warning:|fatal:)' -and $_.Trim() -ne "" })

        if ($LASTEXITCODE -ne 0 -or $changedFiles.Count -eq 0) {
            $rawOutput2 = git diff --name-only "$BaseRef" "$HeadRef" 2>&1
            $changedFiles = @($rawOutput2 | Where-Object { $_ -is [string] -and $_ -notmatch '^(warning:|fatal:)' -and $_.Trim() -ne "" })
        }
    } catch {
        $changedFiles = @()
    }

    if ($changedFiles.Count -eq 0) {
        try {
            $rawOutput3 = git diff --name-only HEAD 2>&1
            $changedFiles = @($rawOutput3 | Where-Object { $_ -is [string] -and $_ -notmatch '^(warning:|fatal:)' -and $_.Trim() -ne "" })
        } catch {
            $changedFiles = @()
        }
    }
    $ErrorActionPreference = $prevEap

    Write-Host "Evaluating $(($changedFiles | Measure-Object).Count) changed file(s)..." -ForegroundColor Cyan

    foreach ($file in $changedFiles) {
        $norm = $file.Replace("\", "/")

        foreach ($gt in $globalTriggers) {
            if ($norm -eq $gt) {
                $hasCodeChanges = $true
                $allAffected = $true
                Write-Host "  Trigger: Global file modified -> $norm" -ForegroundColor Yellow
            }
        }

        foreach ($pkg in $packageMap.Keys) {
            foreach ($pat in $packageMap[$pkg].patterns) {
                if ($norm.StartsWith($pat)) {
                    $hasCodeChanges = $true
                    [void]$affectedPackages.Add($pkg)
                    Write-Host "  Trigger: $pkg affected by -> $norm" -ForegroundColor Green
                }
            }
        }
    }

    if ($allAffected) {
        foreach ($pkg in $packageMap.Keys) {
            [void]$affectedPackages.Add($pkg)
        }
    }
}

$matrixInclude = @()
foreach ($pkg in $packageMap.Keys) {
    if ($affectedPackages.Contains($pkg)) {
        $info = $packageMap[$pkg]
        $matrixInclude += [ordered]@{
            name = $pkg
            config = $info.config
            "test-dir" = $info.patterns[1].TrimEnd('/')
            "output-dir" = $info.outputDir
            "artifact-name" = $info.artifact
        }
    }
}

if ($matrixInclude.Count -eq 0) {
    $matrixJson = "[]"
} elseif ($matrixInclude.Count -eq 1) {
    $singleJson = $matrixInclude[0] | ConvertTo-Json -Compress
    $matrixJson = "[$singleJson]"
} else {
    $matrixJson = $matrixInclude | ConvertTo-Json -Compress
}

Write-Host "`nSummary:" -ForegroundColor Cyan
Write-Host "  Has code changes        : $hasCodeChanges"
Write-Host "  Affected packages count : $($affectedPackages.Count)"
Write-Host "  Matrix JSON             : $matrixJson"

if ($env:GITHUB_OUTPUT) {
    $hasChangesStr = if ($hasCodeChanges) { "true" } else { "false" }
    $hasPkgsStr = if ($affectedPackages.Count -gt 0) { "true" } else { "false" }

    "has_code_changes=$hasChangesStr" | Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
    "has_affected_packages=$hasPkgsStr" | Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
    "affected_count=$($affectedPackages.Count)" | Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
    "matrix=$matrixJson" | Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
}
