# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    Chooses whether build/gate.ps1 passes -SkipCoverage to build/dod.ps1, and the line the gate prints when it does,
    as build/gate.ps1's help says.
.DESCRIPTION
    Returns SkipCoverage true, with a line that says the Coverage stage is skipped, when the caller gives no filter,
    GitHubActions isn't true and MlDsa is a type whose IsSupported is false; otherwise SkipCoverage is false and the
    line is empty. A null MlDsa, the type that doesn't resolve on a PowerShell older than 7.6, gives false too, and a
    caller's filter skips the Coverage stage on its own, as build/dod.ps1 says. build/Test-GateFilter.ps1 passes
    stand-ins for the type, so it checks each case on any machine.
.OUTPUTS
    An object whose SkipCoverage says whether to pass -SkipCoverage on, and whose Message is the line to print, or
    empty.
#>
[CmdletBinding()]
param(
    [string]$Filter,
    [string]$GitHubActions = $env:GITHUB_ACTIONS,
    [type]$MlDsa = ('System.Security.Cryptography.MLDsa' -as [type])
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $Filter -and $GitHubActions -ne 'true' -and $MlDsa -and -not $MlDsa::IsSupported) {
    return [pscustomobject]@{
        SkipCoverage = $true
        Message = 'Coverage: skipped, because the platform''s cryptography lacks ML-DSA, whose tests skip here; ' +
            'CI checks it.'
    }
}
[pscustomobject]@{ SkipCoverage = $false; Message = '' }
