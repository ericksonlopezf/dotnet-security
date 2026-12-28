# Copyright (c) Erickson Lopez. MIT License.
<#
.SYNOPSIS
    Runs Stryker.NET mutation testing locally across all or selected ecosystem packages.
.DESCRIPTION
    Executes Stryker with package-specific configuration files and designated output directories.
.PARAMETER Package
    Target package to mutate (default: "All"). Accepts any package key or "All".
.PARAMETER MutationLevel
    Mutation level to run (Basic, Standard, Advanced, Complete). Default is Standard.
#>

[CmdletBinding()]
param (
    [string]$Package = "All",
    [ValidateSet("Basic", "Standard", "Advanced", "Complete")]
    [string]$MutationLevel = "Standard"
)

$ErrorActionPreference = "Stop"

$packages = [ordered]@{
    "Core"                = @{ config = "stryker-config.json"; output = "StrykerOutput/core"; proj = "EricksonLopez.Security.csproj"; testDir = "tests/EricksonLopez.Security.Tests"; testProj = "EricksonLopez.Security.Tests.csproj" }
    "Abstractions"        = @{ config = "stryker-abstractions-config.json"; output = "StrykerOutput/abstractions"; proj = "EricksonLopez.Security.Abstractions.csproj"; testDir = "tests/EricksonLopez.Security.Abstractions.Tests"; testProj = "EricksonLopez.Security.Abstractions.Tests.csproj" }
    "Analyzers"           = @{ config = "stryker-analyzers-config.json"; output = "StrykerOutput/analyzers"; proj = "EricksonLopez.Security.Analyzers.csproj"; testDir = "tests/EricksonLopez.Security.Analyzers.Tests"; testProj = "EricksonLopez.Security.Analyzers.Tests.csproj" }
    "AspNetCore"          = @{ config = "stryker-aspnetcore-config.json"; output = "StrykerOutput/aspnetcore"; proj = "EricksonLopez.Security.AspNetCore.csproj"; testDir = "tests/EricksonLopez.Security.AspNetCore.Tests"; testProj = "EricksonLopez.Security.AspNetCore.Tests.csproj" }
    "Aws"                 = @{ config = "stryker-aws-config.json"; output = "StrykerOutput/aws"; proj = "EricksonLopez.Security.Aws.csproj"; testDir = "tests/EricksonLopez.Security.Aws.Tests"; testProj = "EricksonLopez.Security.Aws.Tests.csproj" }
    "Azure"               = @{ config = "stryker-azure-config.json"; output = "StrykerOutput/azure"; proj = "EricksonLopez.Security.Azure.csproj"; testDir = "tests/EricksonLopez.Security.Azure.Tests"; testProj = "EricksonLopez.Security.Azure.Tests.csproj" }
    "Cryptography"        = @{ config = "stryker-cryptography-config.json"; output = "StrykerOutput/cryptography"; proj = "EricksonLopez.Security.Cryptography.csproj"; testDir = "tests/EricksonLopez.Security.Cryptography.Tests"; testProj = "EricksonLopez.Security.Cryptography.Tests.csproj" }
    "CryptographyPkcs11"  = @{ config = "stryker-cryptography-pkcs11-config.json"; output = "StrykerOutput/cryptographypkcs11"; proj = "EricksonLopez.Security.Cryptography.Pkcs11.csproj"; testDir = "tests/EricksonLopez.Security.Cryptography.Pkcs11.Tests"; testProj = "EricksonLopez.Security.Cryptography.Pkcs11.Tests.csproj" }
    "CryptographyXmlDSig" = @{ config = "stryker-cryptography-xmldsig-config.json"; output = "StrykerOutput/cryptographyxmldsig"; proj = "EricksonLopez.Security.Cryptography.XmlDSig.csproj"; testDir = "tests/EricksonLopez.Security.Cryptography.XmlDSig.Tests"; testProj = "EricksonLopez.Security.Cryptography.XmlDSig.Tests.csproj" }
    "GoogleCloud"         = @{ config = "stryker-googlecloud-config.json"; output = "StrykerOutput/googlecloud"; proj = "EricksonLopez.Security.GoogleCloud.csproj"; testDir = "tests/EricksonLopez.Security.GoogleCloud.Tests"; testProj = "EricksonLopez.Security.GoogleCloud.Tests.csproj" }
    "HashiCorpVault"      = @{ config = "stryker-hashicorpvault-config.json"; output = "StrykerOutput/hashicorpvault"; proj = "EricksonLopez.Security.HashiCorpVault.csproj"; testDir = "tests/EricksonLopez.Security.HashiCorpVault.Tests"; testProj = "EricksonLopez.Security.HashiCorpVault.Tests.csproj" }
    "Mediator"            = @{ config = "stryker-mediator-config.json"; output = "StrykerOutput/mediator"; proj = "EricksonLopez.Security.Mediator.csproj"; testDir = "tests/EricksonLopez.Security.Mediator.Tests"; testProj = "EricksonLopez.Security.Mediator.Tests.csproj" }
    "Mfa"                 = @{ config = "stryker-mfa-config.json"; output = "StrykerOutput/mfa"; proj = "EricksonLopez.Security.Mfa.csproj"; testDir = "tests/EricksonLopez.Security.Mfa.Tests"; testProj = "EricksonLopez.Security.Mfa.Tests.csproj" }
    "Network"             = @{ config = "stryker-network-config.json"; output = "StrykerOutput/network"; proj = "EricksonLopez.Security.Network.csproj"; testDir = "tests/EricksonLopez.Security.Network.Tests"; testProj = "EricksonLopez.Security.Network.Tests.csproj" }
    "OpenTelemetry"       = @{ config = "stryker-opentelemetry-config.json"; output = "StrykerOutput/opentelemetry"; proj = "EricksonLopez.Security.OpenTelemetry.csproj"; testDir = "tests/EricksonLopez.Security.OpenTelemetry.Tests"; testProj = "EricksonLopez.Security.OpenTelemetry.Tests.csproj" }
    "Pki"                 = @{ config = "stryker-pki-config.json"; output = "StrykerOutput/pki"; proj = "EricksonLopez.Security.Pki.csproj"; testDir = "tests/EricksonLopez.Security.Pki.Tests"; testProj = "EricksonLopez.Security.Pki.Tests.csproj" }
    "PrivacyHibp"         = @{ config = "stryker-privacy-hibp-config.json"; output = "StrykerOutput/privacyhibp"; proj = "EricksonLopez.Security.Privacy.Hibp.csproj"; testDir = "tests/EricksonLopez.Security.Privacy.Hibp.Tests"; testProj = "EricksonLopez.Security.Privacy.Hibp.Tests.csproj" }
    "Saml2"               = @{ config = "stryker-saml2-config.json"; output = "StrykerOutput/saml2"; proj = "EricksonLopez.Security.Saml2.csproj"; testDir = "tests/EricksonLopez.Security.Saml2.Tests"; testProj = "EricksonLopez.Security.Saml2.Tests.csproj" }
    "WebAuthnFido2"       = @{ config = "stryker-webauthn-fido2-config.json"; output = "StrykerOutput/webauthnfido2"; proj = "EricksonLopez.Security.WebAuthn.Fido2.csproj"; testDir = "tests/EricksonLopez.Security.WebAuthn.Fido2.Tests"; testProj = "EricksonLopez.Security.WebAuthn.Fido2.Tests.csproj" }
    "WebAuthnFido2Mds3"   = @{ config = "stryker-webauthn-fido2-mds3-config.json"; output = "StrykerOutput/webauthnfido2mds3"; proj = "EricksonLopez.Security.WebAuthn.Fido2.Mds3.csproj"; testDir = "tests/EricksonLopez.Security.WebAuthn.Fido2.Mds3.Tests"; testProj = "EricksonLopez.Security.WebAuthn.Fido2.Mds3.Tests.csproj" }
    "Testing"             = @{ config = "stryker-testing-config.json"; output = "StrykerOutput/testing"; proj = "EricksonLopez.Security.Testing.csproj"; testDir = "tests/EricksonLopez.Security.Testing.Tests"; testProj = "EricksonLopez.Security.Testing.Tests.csproj" }
    "ZeroTrust"           = @{ config = "stryker-zerotrust-config.json"; output = "StrykerOutput/zerotrust"; proj = "EricksonLopez.Security.ZeroTrust.csproj"; testDir = "tests/EricksonLopez.Security.ZeroTrust.Tests"; testProj = "EricksonLopez.Security.ZeroTrust.Tests.csproj" }
    "ZeroTrustPostgreSql" = @{ config = "stryker-zerotrust-postgresql-config.json"; output = "StrykerOutput/zerotrust-postgresql"; proj = "EricksonLopez.Security.ZeroTrust.PostgreSql.csproj"; testDir = "tests/EricksonLopez.Security.ZeroTrust.PostgreSql.Tests"; testProj = "EricksonLopez.Security.ZeroTrust.PostgreSql.Tests.csproj" }
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $repoRoot

$targets = @()
if ($Package -eq "All") {
    $targets = $packages.Keys
} elseif ($packages.Contains($Package)) {
    $targets = @($Package)
} else {
    Write-Error "Unknown package '$Package'. Available options: $($packages.Keys -join ', '), All"
    exit 1
}

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "  STRYKER.NET LOCAL MUTATION TESTING RUNNER       " -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "Target Packages: $($targets -join ', ')"
Write-Host "Mutation Level : $MutationLevel`n"

dotnet tool restore 2>$null
$useLocalTool = ($LASTEXITCODE -eq 0)

$prevStrykerRun = $env:STRYKER_MUTATION_RUN
$env:STRYKER_MUTATION_RUN = "true"
$failed = $false

try {
    foreach ($t in $targets) {
        $entry = $packages[$t]
        $configPath = Join-Path $repoRoot $entry.config
        $outputDir = Join-Path $repoRoot $entry.output
        $testDir = Join-Path $repoRoot $entry.testDir

        if (-not (Test-Path $configPath)) {
            Write-Warning "Configuration file '$($entry.config)' not found. Skipping $t."
            continue
        }

        Write-Host "Running Stryker for $t ($($entry.config))..." -ForegroundColor Yellow
        Push-Location $testDir
        try {
            if ($useLocalTool) {
                dotnet tool run dotnet-stryker --config-file $configPath --project $entry.proj --test-project $entry.testProj --mutation-level $MutationLevel --concurrency 2 --output $outputDir
            } else {
                dotnet stryker --config-file $configPath --project $entry.proj --test-project $entry.testProj --mutation-level $MutationLevel --concurrency 2 --output $outputDir
            }
            $strykerExit = $LASTEXITCODE
        } finally {
            Pop-Location
        }
        if ($strykerExit -ne 0) {
            Write-Host "[FAIL] Stryker failed or fell below break threshold for $t" -ForegroundColor Red
            $failed = $true
        } else {
            Write-Host "[OK] $t passed Stryker mutation testing." -ForegroundColor Green
        }
    }
} finally {
    if ($null -eq $prevStrykerRun) {
        Remove-Item Env:STRYKER_MUTATION_RUN -ErrorAction SilentlyContinue
    } else {
        $env:STRYKER_MUTATION_RUN = $prevStrykerRun
    }
}

if ($failed) {
    Write-Host "`nOne or more packages failed the mutation quality gate." -ForegroundColor Red
    exit 1
}

Write-Host "`nAll tested packages passed the Stryker mutation quality gate!" -ForegroundColor Green
exit 0
