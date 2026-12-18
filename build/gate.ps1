# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    The project's gate: the build guards check (build/Test-BuildGuards.ps1), the gate filter check
    (build/Test-GateFilter.ps1), the prelude's check (build/Test-Env.ps1), the offline test of the native AOT smoke
    check (build/Test-AotSmokeExit.ps1), the API map check (build/check-api-map.mjs), the readme samples check
    (build/check-readme-samples.mjs) with its test (build/check-readme-samples.test.mjs), then the Definition of Done,
    build/dod.ps1.
.DESCRIPTION
    build/dod.ps1 is template-owned and has no stage for the project's own checks, so this script runs them before it.
    The API map and readme samples checks run on Node.js: a shell without it skips them, but in GitHub Actions, where
    GITHUB_ACTIONS is true, the gate fails without it, so CI never passes with them skipped.
    Outside GitHub Actions, on a platform whose cryptography lacks ML-DSA, the post-quantum tests skip and the
    coverage falls below build/dod.ps1's minimum, so the gate passes it -SkipCoverage, which leaves out the Coverage
    stage and still runs every test, and says so. CI's runners have ML-DSA, so CI always checks it.
    build/Resolve-GateFilter.ps1 chooses whether to skip it, and build/Test-GateFilter.ps1 checks its choice on any
    machine.
    -Fast and -Filter are passed on to build/dod.ps1.
#>
[CmdletBinding()]
param([switch]$Fast, [string]$Filter)
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    # CI runs the Node.js checks below: in GitHub Actions, which sets GITHUB_ACTIONS to true, a runner without Node.js
    # fails the gate here instead of skipping them. A local shell without Node.js still skips them.
    if ($env:GITHUB_ACTIONS -eq 'true' -and -not (Get-Command node -ErrorAction Ignore)) {
        'Node.js checks: FAILED. GitHub Actions runs them, and Node.js is not on PATH.'
        exit 1
    }
    # Each guard of Directory.Build.targets and build/NCode.Secrets.Boundary.targets passes and refuses the fixture
    # projects it should, so a guard an edit breaks fails here instead of passing every project (ADR-1594).
    ./build/Test-BuildGuards.ps1
    # build/Resolve-GateFilter.ps1, which chooses whether the Coverage stage below is skipped, passes each case with
    # stand-ins for the platform's ML-DSA, so a fault in it fails here on every machine, not only without ML-DSA.
    ./build/Test-GateFilter.ps1
    # build/env.ps1, the workflow's prelude, puts a per-user .NET installation first on PATH only where global.json
    # accepts one of its SDKs. Its check runs it against stand-in installations, so a fault in it fails here on every
    # machine, not only on one with such an installation.
    ./build/Test-Env.ps1
    # CI runs the native AOT smoke check, build/Test-AotSmoke.ps1, after the gate, on a runner with the native
    # toolchain (ADR-1654). Its exits are tested offline here, against a fake publish and application, so a check an
    # edit breaks fails here instead of passing or blocking every pull request.
    ./build/Test-AotSmokeExit.ps1
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    # The site's API map has an entry for every public type of every package, and for nothing else
    # (docs/site/reference/api-map.mdx). The check runs on Node.js, which CI's runner has; a shell without it skips it.
    if (Get-Command node -ErrorAction Ignore) {
        node build/check-api-map.mjs
        if ($LASTEXITCODE) { exit $LASTEXITCODE }
    }
    else { 'API map: skipped, because Node.js is not on PATH.' }
    # Each readme's copy of a sample region, such as the README's quick start, is the region as the site shows it
    # (build/check-readme-samples.mjs). Its test (build/check-readme-samples.test.mjs) runs it first on fixtures, so a
    # fault that would pass a stale copy fails here. Both run on Node.js too, so a shell without it skips them.
    if (Get-Command node -ErrorAction Ignore) {
        node --test build/check-readme-samples.test.mjs
        if ($LASTEXITCODE) { exit $LASTEXITCODE }
        node build/check-readme-samples.mjs
        if ($LASTEXITCODE) { exit $LASTEXITCODE }
    }
    else { 'Readme samples: skipped, because Node.js is not on PATH.' }
    # Outside GitHub Actions, where the platform's cryptography lacks ML-DSA and no -Filter is given,
    # build/Resolve-GateFilter.ps1 says to skip build/dod.ps1's Coverage stage, with the line that says so, as this
    # script's help says; otherwise it says not to.
    $gateFilter = & (Join-Path $PSScriptRoot 'Resolve-GateFilter.ps1') -Filter $Filter
    if ($gateFilter.Message) { $gateFilter.Message }
    $dod = @{}
    if ($Fast) { $dod.Fast = $true }
    if ($Filter) { $dod.Filter = $Filter }
    if ($gateFilter.SkipCoverage) { $dod.SkipCoverage = $true }
    & (Join-Path $PSScriptRoot 'dod.ps1') @dod
    exit $LASTEXITCODE
}
finally { Pop-Location }
