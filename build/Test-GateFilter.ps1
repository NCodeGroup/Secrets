# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    Checks build/Resolve-GateFilter.ps1, which chooses whether the gate skips its Coverage stage.

.DESCRIPTION
    Calls build/Resolve-GateFilter.ps1 with stand-ins for System.Security.Cryptography.MLDsa, one whose IsSupported is
    false and one whose IsSupported is true, and with GitHubActions given, so each case runs the same on any machine,
    whatever its cryptography has and wherever it runs. It builds nothing and writes no file. It exits 0 when every
    case passes, and throws on the first that fails.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# build/Resolve-GateFilter.ps1 reads the MLDsa type only through its static IsSupported.
class UnsupportedMlDsa { static [bool] $IsSupported = $false }
class SupportedMlDsa { static [bool] $IsSupported = $true }

$resolve = Join-Path $PSScriptRoot 'Resolve-GateFilter.ps1'
$skipped = 'Coverage: skipped, because the platform''s cryptography lacks ML-DSA'
$testCount = 0

function Pass([string]$Name) {
    $script:testCount++
    Write-Host "PASS: $Name"
}

function Assert-Resolves([string]$Name, [string]$Filter, [string]$GitHubActions, [type]$MlDsa, [bool]$ExpectSkip) {
    $result = & $resolve -Filter $Filter -GitHubActions $GitHubActions -MlDsa $MlDsa
    $said = $result.Message.StartsWith($skipped, [StringComparison]::Ordinal)
    if ($result.SkipCoverage -ne $ExpectSkip -or $said -ne $ExpectSkip -or (-not $ExpectSkip -and $result.Message)) {
        throw "Test '$Name' expected SkipCoverage $ExpectSkip, got $($result.SkipCoverage) and '$($result.Message)'."
    }
    Pass $Name
}

Assert-Resolves 'without ML-DSA, outside CI, the gate skips Coverage' '' '' ([UnsupportedMlDsa]) $true
Assert-Resolves 'without ML-DSA, in GitHub Actions, the gate checks Coverage' '' 'true' ([UnsupportedMlDsa]) $false
Assert-Resolves 'with ML-DSA, in GitHub Actions, the gate checks Coverage' '' 'true' ([SupportedMlDsa]) $false
Assert-Resolves 'with ML-DSA, outside CI, the gate checks Coverage' '' '' ([SupportedMlDsa]) $false
Assert-Resolves 'without the MLDsa type, the gate checks Coverage' '' '' $null $false
Assert-Resolves 'without ML-DSA, a caller''s filter leaves Coverage to dod' 'FullyQualifiedName~OrderStore' '' ([UnsupportedMlDsa]) $false

Write-Host "Gate filter: $testCount tests passed."
