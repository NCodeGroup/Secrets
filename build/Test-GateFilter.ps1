# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    Checks build/Resolve-GateFilter.ps1, which chooses the test filter that skips the gate's Coverage stage.

.DESCRIPTION
    Calls build/Resolve-GateFilter.ps1 with stand-ins for System.Security.Cryptography.MLDsa, one whose IsSupported is
    false and one whose IsSupported is true, and with GitHubActions given, so each case runs the same on any machine,
    whatever its cryptography has and wherever it runs. Then it checks that the filter that skips the Coverage stage
    matches the tests of every test project under tests/. It builds nothing and writes no file. It exits 0 when every
    case passes, and throws on the first that fails.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# build/Resolve-GateFilter.ps1 reads the MLDsa type only through its static IsSupported.
class UnsupportedMlDsa { static [bool] $IsSupported = $false }
class SupportedMlDsa { static [bool] $IsSupported = $true }

$root = Split-Path -Parent $PSScriptRoot
$resolve = Join-Path $PSScriptRoot 'Resolve-GateFilter.ps1'
$skipped = 'Coverage: skipped, because the platform''s cryptography lacks ML-DSA'
$testCount = 0

function Pass([string]$Name) {
    $script:testCount++
    Write-Host "PASS: $Name"
}

function Assert-Resolves([string]$Name, [string]$Filter, [string]$GitHubActions, [type]$MlDsa, [string]$Expected) {
    $result = & $resolve -Filter $Filter -GitHubActions $GitHubActions -MlDsa $MlDsa
    $skips = $Expected -cne $Filter
    $said = $result.Message.StartsWith($skipped, [StringComparison]::Ordinal)
    if ($result.Filter -cne $Expected -or $said -ne $skips -or (-not $skips -and $result.Message)) {
        throw "Test '$Name' expected the filter '$Expected', got '$($result.Filter)' and '$($result.Message)'."
    }
    Pass $Name
}

$all = 'FullyQualifiedName~.'
$caller = 'FullyQualifiedName~OrderStore'
Assert-Resolves 'without ML-DSA, outside CI, the gate skips Coverage' '' '' ([UnsupportedMlDsa]) $all
Assert-Resolves 'without ML-DSA, in GitHub Actions, the gate checks Coverage' '' 'true' ([UnsupportedMlDsa]) ''
Assert-Resolves 'with ML-DSA, in GitHub Actions, the gate checks Coverage' '' 'true' ([SupportedMlDsa]) ''
Assert-Resolves 'with ML-DSA, outside CI, the gate checks Coverage' '' '' ([SupportedMlDsa]) ''
Assert-Resolves 'without the MLDsa type, the gate checks Coverage' '' '' $null ''
Assert-Resolves 'without ML-DSA, the caller''s filter passes on as it is' $caller '' ([UnsupportedMlDsa]) $caller

# Each test's fully qualified name starts with its project's namespace, so the text the skip's filter must contain
# has to be in every test project's name, or the run without Coverage would leave that project's tests out.
$filter = (& $resolve -Filter '' -GitHubActions '' -MlDsa ([UnsupportedMlDsa])).Filter
if ($filter -notmatch '^FullyQualifiedName~(.+)$') {
    throw "The filter '$filter' that skips Coverage is not a FullyQualifiedName~ filter."
}
$text = $Matches[1]
$tests = Join-Path $root 'tests'
$projects = @(Get-ChildItem -LiteralPath $tests -Recurse -Depth 1 -File -Filter '*.Tests.csproj')
if ($projects.Count -eq 0) {
    throw "No *.Tests.csproj under $tests."
}
foreach ($project in $projects) {
    if (-not $project.BaseName.Contains($text, [StringComparison]::Ordinal)) {
        throw "The filter '$filter' that skips Coverage matches no test of $($project.BaseName)."
    }
}
Pass "the filter that skips Coverage matches the tests of all $($projects.Count) test projects"

Write-Host "Gate filter: $testCount tests passed."
