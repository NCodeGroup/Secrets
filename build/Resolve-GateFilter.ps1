# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    Chooses the test filter build/gate.ps1 passes to build/dod.ps1, and the line the gate prints when that filter
    skips the Coverage stage, as build/gate.ps1's help says.
.DESCRIPTION
    Returns the caller's filter as it is, unless the caller gives none, GitHubActions isn't true and MlDsa is a type
    whose IsSupported is false: then it returns FullyQualifiedName~., which every test matches, since each test's fully
    qualified name holds a dot, and a line that says the Coverage stage is skipped. A null MlDsa, the type that
    doesn't resolve on a PowerShell older than 7.6, returns the caller's filter too. build/Test-GateFilter.ps1 passes
    stand-ins for the type, so it checks each case on any machine.
.OUTPUTS
    An object whose Filter is the filter to pass on, empty for none, and whose Message is the line to print, or empty.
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
        Filter = 'FullyQualifiedName~.'
        Message = 'Coverage: skipped, because the platform''s cryptography lacks ML-DSA, whose tests skip here; ' +
            'CI checks it.'
    }
}
[pscustomobject]@{ Filter = $Filter; Message = '' }
