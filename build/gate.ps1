# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    The project's gate: the build guards check (build/Test-BuildGuards.ps1), the API map check
    (build/check-api-map.mjs), the readme samples check (build/check-readme-samples.mjs) with its test
    (build/check-readme-samples.test.mjs), then the Definition of Done, build/dod.ps1.
.DESCRIPTION
    build/dod.ps1 is template-owned and has no stage for the project's own checks, so this script runs them before it.
    The API map and readme samples checks run on Node.js: a shell without it skips them, but in GitHub Actions, where
    GITHUB_ACTIONS is true, the gate fails without it, so CI never passes with them skipped.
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
    $dod = @{}
    if ($Fast) { $dod.Fast = $true }
    if ($Filter) { $dod.Filter = $Filter }
    & (Join-Path $PSScriptRoot 'dod.ps1') @dod
    exit $LASTEXITCODE
}
finally { Pop-Location }
