# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    Checks the build guards of Directory.Build.targets and build/NCode.Secrets.Boundary.targets (ADR-1594) against fixture projects.

.DESCRIPTION
    Copies the repository's Directory.Build.targets and build/NCode.Secrets.Boundary.targets into a folder of its own under
    artifacts/ and writes SDK-less projects, and C# sources for them, that set the properties and items of each case
    and import the copy. A project without an SDK needs no restore, so the check builds nothing of the repository: each
    case runs one guard's target on one project and asserts the exit code and, for a refusal, the record the target's
    message cites. It exits 0 when every case passes, as NCodeGroup/Jose's build/Test-BuildGuards.ps1 does at v0.8.1
    for its copies of these guards.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$repositoryTargets = Join-Path $root 'Directory.Build.targets'
$boundaryTargets = Join-Path $PSScriptRoot 'NCode.Secrets.Boundary.targets'
$fixtureRoot = Join-Path $root 'artifacts' "build-guards-$([guid]::NewGuid().ToString('N'))"
$testCount = 0
$projectCount = 0
$sourceCount = 0

# Writes a project that sets the given lines and then imports the copied targets, which sit two folders above it.
function New-GuardProject([string]$Folder, [string[]]$Lines, [string]$ProjectName, [string]$ProjectFolder = 'Guard') {
    $directory = Join-Path $fixtureRoot $Folder $ProjectFolder
    $null = New-Item -ItemType Directory -Force -Path $directory
    if ($ProjectName -eq '') {
        $script:projectCount++
        $ProjectName = "Case$($script:projectCount)"
    }
    $path = Join-Path $directory "$ProjectName.proj"
    $body = ($Lines | ForEach-Object { "  $_`n" }) -join ''
    Set-Content -LiteralPath $path -Value "<Project>`n$body  <Import Project=`"..\..\Directory.Build.targets`" />`n</Project>`n" -NoNewline -Encoding utf8NoBOM
    return $path
}

# A child process, so the project's errors stay in it. A wrapped error is joined onto one line.
function Invoke-Guard([string]$Path, [string]$Target) {
    $output = & dotnet msbuild $Path "-t:$Target" -nologo -v:q 2>&1 | Out-String
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = ($output -replace '\r?\n\s*', ' ').Trim() }
}

function Pass([string]$Name) {
    $script:testCount++
    Write-Host "PASS: $Name"
}

function Assert-Passes([string]$Name, [string]$Target, [string]$Folder, [string[]]$Lines, [string]$ProjectName = '') {
    $path = New-GuardProject $Folder $Lines $ProjectName
    $run = Invoke-Guard $path $Target
    if ($run.ExitCode -ne 0) {
        throw "Test '$Name' expected $Target to pass, got exit code $($run.ExitCode): $($run.Output)"
    }
    Pass $Name
}

function Assert-Refuses([string]$Name, [string]$Target, [string]$Folder, [string[]]$Lines, [string]$Adr, [string]$ProjectFolder = 'Guard', [string]$ProjectName = '') {
    $path = New-GuardProject $Folder $Lines $ProjectName $ProjectFolder
    $run = Invoke-Guard $path $Target
    if ($run.ExitCode -eq 0 -or -not $run.Output.Contains($Adr, [StringComparison]::Ordinal)) {
        throw "Test '$Name' expected $Target to refuse with $Adr, got exit code $($run.ExitCode): $($run.Output)"
    }
    Pass $Name
}

# Writes a C# source file with the given text and returns the item that compiles it.
function New-GuardSource([string]$Text) {
    $directory = Join-Path $fixtureRoot 'sources'
    $null = New-Item -ItemType Directory -Force -Path $directory
    $script:sourceCount++
    $path = Join-Path $directory "Source$($script:sourceCount).cs"
    Set-Content -LiteralPath $path -Value $Text -NoNewline -Encoding utf8NoBOM
    return "<ItemGroup><Compile Include=`"$path`" /></ItemGroup>"
}

try {
    $null = New-Item -ItemType Directory -Force -Path (Join-Path $fixtureRoot 'build')
    Copy-Item -LiteralPath $repositoryTargets -Destination (Join-Path $fixtureRoot 'Directory.Build.targets')
    Copy-Item -LiteralPath $boundaryTargets -Destination (Join-Path $fixtureRoot 'build' 'NCode.Secrets.Boundary.targets')

    $notPackable = '<PropertyGroup><IsPackable>false</IsPackable></PropertyGroup>'

    $analyzer = '<ItemGroup><Analyzer Include="x.dll" NuGetPackageId="Microsoft.Extensions.Telemetry.Abstractions" /></ItemGroup>'
    $disable = '<PropertyGroup><DisableMicrosoftExtensionsLoggingSourceGenerator>true</DisableMicrosoftExtensionsLoggingSourceGenerator></PropertyGroup>'
    $target = 'RejectLoggingGeneratorReplacement'
    Assert-Refuses 'a src project with the telemetry analyzer is refused' $target 'src' @($analyzer) 'ADR-1594'
    Assert-Refuses 'a src project that disables the logging generator is refused' $target 'src' @($disable) 'ADR-1594'
    Assert-Passes 'a src project that keeps the logging generator passes' $target 'src' @()
    Assert-Passes 'a tests project may carry the telemetry analyzer' $target 'tests' @($notPackable, $analyzer)

    $net10 = '<PropertyGroup><TargetFrameworkIdentifier>.NETCoreApp</TargetFrameworkIdentifier><TargetFrameworkVersion>v10.0</TargetFrameworkVersion></PropertyGroup>'
    $diAbstractions11 = '<ItemGroup><ReferencePath Include="x.dll" NuGetPackageId="Microsoft.Extensions.DependencyInjection.Abstractions" NuGetPackageVersion="11.0.0" /></ItemGroup>'
    $systemTextJson11 = '<ItemGroup><ReferencePath Include="y.dll" NuGetPackageId="System.Text.Json" NuGetPackageVersion="11.0.0" /></ItemGroup>'
    $logging6 = '<ItemGroup><ReferencePath Include="z.dll" NuGetPackageId="Microsoft.Extensions.Logging.Abstractions" NuGetPackageVersion="6.0.0" /></ItemGroup>'
    $target = 'RequireRuntimeBand'
    Assert-Refuses 'a src project on a band package of a later major is refused' $target 'src' @($net10, $diAbstractions11) 'ADR-1594'
    Assert-Refuses 'a src project on System.Text.Json of another major is refused' $target 'src' @($net10, $systemTextJson11) 'ADR-1594'
    Assert-Refuses 'a benchmark project on a band package of an earlier major is refused' $target 'benchmarks' @($notPackable, $net10, $logging6) 'ADR-1594'
    Assert-Passes 'a src project on the band passes' $target 'src' @($net10, '<ItemGroup><ReferencePath Include="x.dll" NuGetPackageId="Microsoft.Extensions.DependencyInjection.Abstractions" NuGetPackageVersion="10.0.15" /></ItemGroup>')
    Assert-Passes 'a dotnet/extensions package keeps its own minor' $target 'tests' @($notPackable, $net10, '<ItemGroup><ReferencePath Include="x.dll" NuGetPackageId="Microsoft.Extensions.TimeProvider.Testing" NuGetPackageVersion="10.11.1" /></ItemGroup>')
    Assert-Passes 'a package outside the band may be of another major' $target 'src' @($net10, '<ItemGroup><ReferencePath Include="x.dll" NuGetPackageId="NCode.Buffers" NuGetPackageVersion="11.0.0" /></ItemGroup>')
    Assert-Passes 'a reference that is no package passes' $target 'src' @($net10, '<ItemGroup><ReferencePath Include="x.dll" /></ItemGroup>')
    Assert-Passes 'a project that is not .NETCoreApp passes' $target 'analyzers' @($notPackable, '<PropertyGroup><TargetFrameworkIdentifier>.NETStandard</TargetFrameworkIdentifier><TargetFrameworkVersion>v2.0</TargetFrameworkVersion></PropertyGroup>', $diAbstractions11)

    $source = '<ItemGroup><Compile Include="Guard.cs" /></ItemGroup>'
    $intermediate = '<PropertyGroup><BaseIntermediateOutputPath>obj\</BaseIntermediateOutputPath></PropertyGroup>'
    $generated = '<ItemGroup><Compile Include="obj\Generated.cs" /></ItemGroup>'
    $described = '<PropertyGroup><Description>A package the guards check.</Description></PropertyGroup>'
    $placeholder = '<PropertyGroup><PackageDescription>Package Description</PackageDescription></PropertyGroup>'
    # MSBuild reads a Description of spaces alone as empty, but keeps the spaces after an expansion and around text, so
    # the next two fixtures are refused only because the guard trims the description.
    $blankDescription = '<PropertyGroup><Description>$(NoDescription)   </Description></PropertyGroup>'
    $placeholderDescription = '<PropertyGroup><Description>  Package Description  </Description></PropertyGroup>'
    $target = 'RequirePackingFollowsFolder'
    # Every src project of the cases below has a readme and a description, apart from the one in its own folder that
    # has no readme and the ones that test the description.
    $null = New-Item -ItemType Directory -Force -Path (Join-Path $fixtureRoot 'src' 'Guard')
    Set-Content -LiteralPath (Join-Path $fixtureRoot 'src' 'Guard' 'README.md') -Value "# Guard`n" -NoNewline -Encoding utf8NoBOM
    Assert-Refuses 'a src project that does not pack is refused' $target 'src' @($described, $notPackable, $source) 'ADR-1594'
    Assert-Refuses 'a tests project that leaves packing unset is refused' $target 'tests' @() 'ADR-1594'
    Assert-Refuses 'a src project without a README.md is refused' $target 'src' @($described, $source) 'add README.md beside the project file (ADR-1594)' 'NoReadme'
    Assert-Refuses 'a src project without code of its own is refused' $target 'src' @($described) 'every package carries code of its own: add the code'
    Assert-Refuses 'a src project whose only code is generated under obj is refused' $target 'src' @($described, $intermediate, $generated) 'every package carries code of its own: add the code'
    Assert-Refuses 'a src project without a description is refused' $target 'src' @($source) 'set Description in the project file (ADR-1594)'
    Assert-Refuses 'a src project whose description is the SDK placeholder is refused' $target 'src' @($placeholder, $source) 'set Description in the project file (ADR-1594)'
    Assert-Refuses 'a src project whose description is blank is refused' $target 'src' @($blankDescription, $source) 'set Description in the project file (ADR-1594)'
    Assert-Refuses 'a src project whose Description is the SDK placeholder between spaces is refused' $target 'src' @($placeholderDescription, $source) 'set Description in the project file (ADR-1594)'
    Assert-Refuses 'a src project whose placeholder PackageDescription wins over its Description is refused' $target 'src' @($described, $placeholder, $source) 'set Description in the project file (ADR-1594)'
    Assert-Passes 'a src project that leaves packing unset passes' $target 'src' @($described, $source)
    Assert-Passes 'a src project with code beside generated code passes' $target 'src' @($described, $intermediate, $generated, $source)
    Assert-Passes 'a tests project that does not pack passes' $target 'tests' @($notPackable)
    Assert-Passes 'a benchmarks project that does not pack passes' $target 'benchmarks' @($notPackable)
    Assert-Passes 'an analyzers project that does not pack passes' $target 'analyzers' @($notPackable)
    # IsPackable false that a project takes from a property, as from its folder's Directory.Build.props, is false to
    # MSBuild but not to build/Update-Baseline.ps1 and .template/Test-Readme.ps1, which read only the project file
    # (ADR-1657).
    $inheritedNotPackable = '<PropertyGroup><FolderIsPackable>false</FolderIsPackable><IsPackable>$(FolderIsPackable)</IsPackable></PropertyGroup>'
    Assert-Refuses 'an analyzers project that does not set IsPackable to false in its own file is refused' $target 'analyzers' @($inheritedNotPackable) 'each counts a project that does not as a package (ADR-1657)'
    Assert-Passes 'a test project whose name ends in .Tests may take IsPackable false from its folder' $target 'tests' @($inheritedNotPackable) 'NCode.Secrets.Sample.Tests'

    $aspNetCore = '<ItemGroup><PackageReference Include="Microsoft.AspNetCore.Http.Abstractions" /></ItemGroup>'
    $sharedFramework = '<ItemGroup><FrameworkReference Include="Microsoft.AspNetCore.App" /></ItemGroup>'
    $kmsSdk = '<ItemGroup><PackageReference Include="AWSSDK.KeyManagementService" /></ItemGroup>'
    $allowedPackages = '<ItemGroup><PackageReference Include="NCode.Buffers" /><PackageReference Include="NCode.Registration" /><PackageReference Include="Microsoft.Extensions.Logging.Abstractions" /><PackageReference Include="JetBrains.Annotations" PrivateAssets="All" /><FrameworkReference Include="Microsoft.NETCore.App" IsImplicitlyDefined="true" /></ItemGroup>'
    $globalAnalyzer = '<ItemGroup><GlobalPackageReference Include="Microsoft.CodeAnalysis.BannedApiAnalyzers" /><PackageReference Include="Microsoft.CodeAnalysis.BannedApiAnalyzers" /></ItemGroup>'
    $testReferences = '<ItemGroup><PackageReference Include="Moq" /><PackageReference Include="xunit" /></ItemGroup>'
    $target = 'RequireNCodeSecretsBoundary'
    Assert-Refuses 'a package that references an ASP.NET Core package is refused' $target 'src' @($aspNetCore) 'ADR-1594' 'Guard' 'NCode.Secrets'
    Assert-Refuses 'a package that references a shared framework is refused' $target 'src' @($sharedFramework) 'ADR-1594' 'Guard' 'NCode.Secrets'
    Assert-Refuses 'a service SDK outside its provider package is refused' $target 'src' @($kmsSdk) 'ADR-1594' 'Guard' 'NCode.Secrets'
    Assert-Passes 'a service SDK in its provider package passes' $target 'src' @($kmsSdk) 'NCode.Secrets.AwsKms'
    Assert-Passes 'a package that references the allowed packages, the registration builder among them, passes' $target 'src' @($allowedPackages) 'NCode.Secrets'
    Assert-Passes 'a global package reference reaches no consumer and passes' $target 'src' @($globalAnalyzer) 'NCode.Secrets'
    Assert-Passes 'a test project may reference any package' $target 'tests' @($notPackable, $testReferences) 'NCode.Secrets.Tests'

    $jwkReference = '<ItemGroup><ProjectReference Include="..\NCode.Jwk\NCode.Jwk.csproj" /></ItemGroup>'
    $josePackage = '<ItemGroup><PackageReference Include="NCode.Jose.Abstractions" /></ItemGroup>'
    $cosePackage = '<ItemGroup><PackageReference Include="ncode.cose" /></ItemGroup>'
    $keyModelReferences = '<ItemGroup><ProjectReference Include="..\NCode.Secrets.Abstractions\NCode.Secrets.Abstractions.csproj" /><PackageReference Include="NCode.Buffers" /><PackageReference Include="NCode.Joseph" /></ItemGroup>'
    $target = 'RequireNCodeSecretsDirection'
    Assert-Refuses 'a package that references NCode.Jwk as a project is refused' $target 'src' @($jwkReference) 'ADR-1594' 'Guard' 'NCode.Secrets.Abstractions'
    Assert-Refuses 'a package that references an NCode.Jose package is refused' $target 'src' @($josePackage) 'ADR-1594' 'Guard' 'NCode.Secrets'
    Assert-Refuses 'a test project that references an NCode.Cose package, in any case, is refused' $target 'tests' @($notPackable, $cosePackage) 'ADR-1594' 'Guard' 'NCode.Secrets.Tests'
    Assert-Passes 'a package that references its contracts, a foundation library and a name that only begins with NCode.Jose passes' $target 'src' @($keyModelReferences) 'NCode.Secrets'

    $otherNamespace = New-GuardSource "namespace NCode.Other.Keys;`n"
    $prefixOnly = New-GuardSource "namespace NCode.SecretsExtras;`n"
    $sampleNamespace = New-GuardSource "namespace NCode.Secrets.Sample;`n"
    $keysNamespace = New-GuardSource "namespace NCode.Secrets.Keys;`n"
    $blockNamespace = New-GuardSource "namespace NCode.Secrets.Tests.Algorithms`n{`n}`n"
    $benchmarkNamespace = New-GuardSource "namespace NCode.Secrets.Benchmarks;`n"
    $otherRoot = '<PropertyGroup><RootNamespace>NCode.Other.Keys</RootNamespace></PropertyGroup>'
    $secretsRoot = '<PropertyGroup><RootNamespace>NCode.Secrets</RootNamespace></PropertyGroup>'
    $target = 'RequireNCodeSecretsNamespaces'
    Assert-Refuses 'a package that declares a namespace of another product is refused' $target 'src' @($otherNamespace) 'ADR-1594' 'Guard' 'NCode.Secrets.Sample'
    Assert-Refuses 'a namespace that only begins with the package ID''s text is refused' $target 'src' @($prefixOnly) 'ADR-1594' 'Guard' 'NCode.Secrets'
    Assert-Refuses 'a package whose root namespace is outside its package ID is refused' $target 'src' @($otherRoot, $sampleNamespace) 'ADR-1594' 'Guard' 'NCode.Secrets.Sample'
    Assert-Refuses 'a test project that declares a namespace of another product is refused' $target 'tests' @($notPackable, $otherNamespace) 'ADR-1594' 'Guard' 'NCode.Secrets.Sample.Tests'
    Assert-Passes 'an abstractions package declares namespaces under its ID without .Abstractions' $target 'src' @($secretsRoot, $keysNamespace) 'NCode.Secrets.Abstractions'
    Assert-Passes 'a test project declares block namespaces under its package ID' $target 'tests' @($notPackable, $blockNamespace) 'NCode.Secrets.Tests'
    Assert-Passes 'the benchmark project declares namespaces under its name' $target 'benchmarks' @($notPackable, $benchmarkNamespace) 'NCode.Secrets.Benchmarks'
    Assert-Passes 'the analyzer tests, whose sources hold other namespaces as test input, pass' $target 'tests' @($notPackable, $otherNamespace) 'NCode.Secrets.Analyzers.Tests'
}
finally {
    if (Test-Path -LiteralPath $fixtureRoot) {
        Remove-Item -LiteralPath $fixtureRoot -Recurse -Force
    }
}

Write-Host "Build guards: $testCount tests passed."
