# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    Checks build/env.ps1, the workflow's prelude, which puts a per-user .NET installation first on PATH.

.DESCRIPTION
    Builds stand-in .NET installations, each a folder with an empty file named as the dotnet executable and an
    sdk/<version> folder for each SDK, and global.json files, in a new folder under the temporary folder. Runs
    build/env.ps1 against them with PATH set to stand-in entries and DOTNET_ROOT unset, and checks that it puts the
    installation first on PATH and sets DOTNET_ROOT to it only where global.json accepts one of its SDKs, and changes
    nothing otherwise. It restores PATH and DOTNET_ROOT after each case, runs no dotnet and deletes its folder. It exits
    0 when every case passes, and throws on the first that fails.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$envScript = Join-Path $PSScriptRoot 'env.ps1'
$separator = [IO.Path]::PathSeparator
$executable = if ($IsWindows) { 'dotnet.exe' } else { 'dotnet' }
$scratch = Join-Path ([IO.Path]::GetTempPath()) "test-env-$([guid]::NewGuid().ToString('N'))"
$unchanged = "first$($separator)second"
$testCount = 0

function Pass([string]$Name) {
    $script:testCount++
    Write-Host "PASS: $Name"
}

# A stand-in installation: the dotnet executable, unless NoExecutable, and an sdk/<version> folder for each SDK.
function New-Installation([string]$Name, [string[]]$Sdks, [switch]$NoExecutable) {
    $folder = Join-Path $scratch $Name
    New-Item -ItemType Directory -Path $folder | Out-Null
    if (-not $NoExecutable) { New-Item -ItemType File -Path (Join-Path $folder $executable) | Out-Null }
    foreach ($sdk in $Sdks) { New-Item -ItemType Directory -Force -Path (Join-Path $folder "sdk/$sdk") | Out-Null }
    $folder
}

function New-GlobalJson([string]$Name, [string]$Json) {
    $file = Join-Path $scratch "$Name.json"
    Set-Content -LiteralPath $file -Value $Json
    $file
}

# Runs build/env.ps1 with PATH set to Path and DOTNET_ROOT unset, and returns what it left in both.
function Invoke-Env([string]$UserDotnet, [string]$GlobalJson, [string]$Path = $unchanged) {
    $savedPath = $env:PATH
    $savedRoot = $env:DOTNET_ROOT
    try {
        $env:PATH = $Path
        $env:DOTNET_ROOT = $null
        & $envScript -UserDotnet $UserDotnet -GlobalJson $GlobalJson
        [pscustomobject]@{ Path = $env:PATH; Root = $env:DOTNET_ROOT }
    }
    finally {
        $env:PATH = $savedPath
        $env:DOTNET_ROOT = $savedRoot
    }
}

function Assert-Applies([string]$Name, [string]$UserDotnet, [string]$GlobalJson) {
    $result = Invoke-Env $UserDotnet $GlobalJson
    $folder = (Resolve-Path -LiteralPath $UserDotnet).ProviderPath
    $expected = "$folder$separator$unchanged"
    if ($result.Path -cne $expected -or $result.Root -cne $folder) {
        throw "Test '$Name' expected PATH '$expected' and DOTNET_ROOT '$folder', " +
            "got '$($result.Path)' and '$($result.Root)'."
    }
    Pass $Name
}

function Assert-Unchanged([string]$Name, [string]$UserDotnet, [string]$GlobalJson) {
    $result = Invoke-Env $UserDotnet $GlobalJson
    if ($result.Path -cne $unchanged -or $null -ne $result.Root) {
        throw "Test '$Name' expected PATH '$unchanged' and no DOTNET_ROOT, got '$($result.Path)' and '$($result.Root)'."
    }
    Pass $Name
}

New-Item -ItemType Directory -Path $scratch | Out-Null
try {
    $latestFeature = New-GlobalJson 'feature' '{ "sdk": { "version": "10.0.405", "rollForward": "latestFeature" } }'
    $patch = New-GlobalJson 'patch' '{ "sdk": { "version": "10.0.405" } }'
    $disable = New-GlobalJson 'disable' '{ "sdk": { "version": "10.0.405", "rollForward": "disable" } }'
    $noVersion = New-GlobalJson 'no-version' '{ "msbuild-sdks": {} }'
    $fourParts = New-GlobalJson 'four-parts' '{ "sdk": { "version": "10.0.405.1", "rollForward": "latestFeature" } }'
    $twoParts = New-GlobalJson 'two-parts' '{ "sdk": { "version": "10.0", "rollForward": "latestFeature" } }'
    $malformed = New-GlobalJson 'malformed' '{ "sdk": { "version": "10.0.4xx", "rollForward": "latestFeature" } }'
    $missingJson = Join-Path $scratch 'missing.json'
    # A global.json pinning 10.0.405 under each other rollForward value, and under 'latest', which env.ps1 doesn't know.
    $roll = @{}
    foreach ($value in 'patch', 'latestPatch', 'feature', 'minor', 'latestMinor', 'major', 'latestMajor', 'latest') {
        $json = '{ "sdk": { "version": "10.0.405", "rollForward": "' + $value + '" } }'
        $roll[$value] = New-GlobalJson "roll-$value" $json
    }
    $pinned = New-Installation 'pinned' '10.0.405'
    $laterBand = New-Installation 'later-band' '10.0.500'
    $laterPatch = New-Installation 'later-patch' '10.0.406'
    $older = New-Installation 'older' '10.0.404'
    $laterMinor = New-Installation 'later-minor' '10.1.100'
    $laterMajor = New-Installation 'later-major' '11.0.100'
    $prerelease = New-Installation 'prerelease' '10.0.500-preview.1'
    $noExecutable = New-Installation 'no-executable' '10.0.405' -NoExecutable
    $missing = Join-Path $scratch 'missing'

    Assert-Applies 'an installation with the pinned SDK goes first on PATH' $pinned $latestFeature
    Assert-Applies 'under latestFeature, a later feature band goes first on PATH' $laterBand $latestFeature
    Assert-Applies 'without rollForward, a later patch goes first on PATH' $laterPatch $patch
    Assert-Unchanged 'an installation with only an older SDK changes nothing' $older $latestFeature
    Assert-Unchanged 'under latestFeature, a later minor version changes nothing' $laterMinor $latestFeature
    Assert-Unchanged 'a prerelease SDK changes nothing' $prerelease $latestFeature
    Assert-Unchanged 'without rollForward, a later feature band changes nothing' $laterBand $patch
    Assert-Unchanged 'under disable, a later patch changes nothing' $laterPatch $disable
    Assert-Unchanged 'an installation without the dotnet executable changes nothing' $noExecutable $latestFeature
    Assert-Unchanged 'a missing installation changes nothing' $missing $latestFeature
    Assert-Unchanged 'a global.json without sdk.version changes nothing' $pinned $noVersion
    Assert-Applies 'under patch, a later patch goes first on PATH' $laterPatch $roll.patch
    Assert-Applies 'under latestPatch, a later patch goes first on PATH' $laterPatch $roll.latestPatch
    Assert-Applies 'under feature, a later feature band goes first on PATH' $laterBand $roll.feature
    Assert-Applies 'under minor, a later minor version goes first on PATH' $laterMinor $roll.minor
    Assert-Applies 'under latestMinor, a later minor version goes first on PATH' $laterMinor $roll.latestMinor
    Assert-Unchanged 'under latestMinor, a later major version changes nothing' $laterMajor $roll.latestMinor
    Assert-Applies 'under major, a later major version goes first on PATH' $laterMajor $roll.major
    Assert-Applies 'under latestMajor, a later major version goes first on PATH' $laterMajor $roll.latestMajor
    Assert-Applies 'under disable, the pinned SDK goes first on PATH' $pinned $disable
    Assert-Unchanged 'an unknown rollForward changes nothing' $pinned $roll.latest
    Assert-Unchanged 'a missing global.json changes nothing' $pinned $missingJson
    Assert-Unchanged 'a four-part sdk.version changes nothing' $laterBand $fourParts
    Assert-Unchanged 'a two-part sdk.version changes nothing' $laterBand $twoParts
    Assert-Unchanged 'a malformed sdk.version changes nothing' $laterBand $malformed

    $folder = (Resolve-Path -LiteralPath $pinned).ProviderPath
    $repeated = @('first', $folder, 'second', "$folder$([IO.Path]::DirectorySeparatorChar)") -join $separator
    $result = Invoke-Env $pinned $latestFeature $repeated
    $expected = @($folder, 'first', 'second') -join $separator
    if ($result.Path -cne $expected) { throw "Test 'once on PATH' expected PATH '$expected', got '$($result.Path)'." }
    Pass 'an installation already on PATH is left on it once, first'

    $preference = & {
        $ErrorActionPreference = 'Continue'
        . $envScript -UserDotnet $pinned -GlobalJson $noVersion
        "$ErrorActionPreference"
    }
    if ($preference -cne 'Continue') {
        throw "Test 'dot-sourced' expected ErrorActionPreference Continue, got '$preference'."
    }
    Pass 'dot-sourced, it leaves the session''s ErrorActionPreference as it was'
}
finally {
    Remove-Item -LiteralPath $scratch -Recurse -Force
}

Write-Host "Prelude: $testCount tests passed."
