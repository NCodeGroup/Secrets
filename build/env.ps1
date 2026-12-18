# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    The workflow's prelude, which the Landing section of AGENTS.md names: puts a per-user .NET installation that holds
    an SDK global.json accepts first on PATH, and sets DOTNET_ROOT to it.
.DESCRIPTION
    Where the SDK global.json pins is installed per user, in ~/.dotnet, and not machine-wide, the dotnet on PATH finds
    no SDK that global.json accepts. When UserDotnet holds the dotnet executable and an sdk/<version> folder whose
    release version global.json's sdk.version and rollForward accept, this script puts UserDotnet first on PATH,
    removing any other entry for it, and sets DOTNET_ROOT to it, so dotnet and the programs it starts, such as a test
    host, use that installation. Otherwise, such as on CI's runners or where the SDK is installed machine-wide, it
    changes nothing. A global.json without a release sdk.version, or with a rollForward it doesn't know, changes
    nothing either. The workflow dot-sources it in its own session, so it sets no preference variable there and never
    exits. build/Test-Env.ps1 checks it.
.PARAMETER UserDotnet
    The per-user .NET installation. Defaults to ~/.dotnet.
.PARAMETER GlobalJson
    The global.json that names the SDK. Defaults to the one at the repository root.
#>
[CmdletBinding()]
param(
    [string]$UserDotnet = (Join-Path $HOME '.dotnet'),
    [string]$GlobalJson = (Join-Path (Split-Path -Parent $PSScriptRoot) 'global.json')
)

# A script block of its own, so its preferences, function and variables stay out of the session that dot-sources this.
& {
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    $executable = Join-Path $UserDotnet $(if ($IsWindows) { 'dotnet.exe' } else { 'dotnet' })
    if (-not (Test-Path -LiteralPath $executable -PathType Leaf)) { return }
    if (-not (Test-Path -LiteralPath $GlobalJson -PathType Leaf)) { return }
    $json = Get-Content -Raw -LiteralPath $GlobalJson | ConvertFrom-Json -AsHashtable
    $sdk = @{}
    if ($json -is [Collections.IDictionary] -and $json['sdk'] -is [Collections.IDictionary]) { $sdk = $json['sdk'] }
    $pinned = "$($sdk['version'])" -as [version]
    if (-not $pinned -or $pinned.Build -lt 0 -or $pinned.Revision -ge 0) { return }
    # How many parts of the version rollForward holds: major, minor, feature band (the hundreds digit of the patch
    # part) and patch. build/Install-Dotnet.ps1 reads the same policy, but it is the template's, takes the newest
    # release from Microsoft's release metadata and needs the network; this script reads only the folder it is given,
    # offline, so the two share no code. build/Test-Env.ps1 covers each value here.
    $held = switch ("$($sdk['rollForward'])") {
        { $_ -in '', 'patch', 'latestPatch' } { 3 }
        { $_ -in 'feature', 'latestFeature' } { 2 }
        { $_ -in 'minor', 'latestMinor' } { 1 }
        { $_ -in 'major', 'latestMajor' } { 0 }
        'disable' { 4 }
    }
    if ($null -eq $held) { return }
    function Get-HeldPart([version]$Version) {
        $parts = @($Version.Major, $Version.Minor, [int][Math]::Floor($Version.Build / 100), $Version.Build)
        ($parts | Select-Object -First $held) -join '.'
    }
    $sdks = @(Get-ChildItem -LiteralPath (Join-Path $UserDotnet 'sdk') -Directory -ErrorAction Ignore)
    $accepted = @($sdks | Where-Object {
        $version = $_.Name -as [version]
        $version -and $version.Build -ge 0 -and $version.Revision -lt 0 -and $version -ge $pinned -and
        (Get-HeldPart $version) -eq (Get-HeldPart $pinned)
    })
    if (-not $accepted) { return }
    $folder = (Resolve-Path -LiteralPath $UserDotnet).ProviderPath.TrimEnd('\', '/')
    $separator = [IO.Path]::PathSeparator
    $others = @("$env:PATH".Split($separator) | Where-Object { $_ -and $_.TrimEnd('\', '/') -ne $folder })
    $env:PATH = (@($folder) + $others) -join $separator
    $env:DOTNET_ROOT = $folder
}
