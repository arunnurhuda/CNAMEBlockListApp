<#
.SYNOPSIS
    Builds and packages CNAMEBlockListApp, an installable Technitium DNS Server application.

.DESCRIPTION
    Verifies the toolchain, clones/updates the official Technitium repositories, builds the required
    TechnitiumLibrary projects, builds the app, runs the test suite, packages an installable ZIP and
    then verifies that ZIP by loading it the same way the DNS server does.

.PARAMETER SkipTests
    Skip the unit test run (the package verification tests still run).

.PARAMETER SkipRepoUpdate
    Do not run "git fetch"/"git pull" on the already cloned Technitium repositories.

.PARAMETER Configuration
    Build configuration. Defaults to Release.

.EXAMPLE
    .\build.ps1
#>

[CmdletBinding()]
param(
    [switch]$SkipTests,
    [switch]$SkipRepoUpdate,
    [string]$Configuration = "Release"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$RepoRoot     = Split-Path -Parent $MyInvocation.MyCommand.Definition
$ExternalDir  = Join-Path $RepoRoot "external"
$DnsServerDir = Join-Path $ExternalDir "DnsServer"
$LibraryDir   = Join-Path $ExternalDir "TechnitiumLibrary"
$SrcProject   = Join-Path $RepoRoot "src\CNAMEBlockListApp\CNAMEBlockListApp.csproj"
$TestProject  = Join-Path $RepoRoot "tests\CNAMEBlockListApp.Tests\CNAMEBlockListApp.Tests.csproj"
$OutputDir    = Join-Path $RepoRoot "output"
$StagingDir   = Join-Path $OutputDir "package"
$PackagePath  = Join-Path $OutputDir "CNAMEBlockListApp.zip"

$AppName            = "CNAMEBlockListApp"
$RequiredSdkMajor   = 10
$DnsServerRepoUrl   = "https://github.com/TechnitiumSoftware/DnsServer.git"
$LibraryRepoUrl     = "https://github.com/TechnitiumSoftware/TechnitiumLibrary.git"

$StepNumber = 0

function Write-Step {
    param([string]$Message)
    $script:StepNumber++
    Write-Host ""
    Write-Host ("[{0}] {1}" -f $script:StepNumber, $Message) -ForegroundColor Cyan
}

function Write-Ok {
    param([string]$Message)
    Write-Host ("    OK  {0}" -f $Message) -ForegroundColor Green
}

function Write-Info {
    param([string]$Message)
    Write-Host ("        {0}" -f $Message) -ForegroundColor DarkGray
}

function Fail {
    param([string]$Message)
    Write-Host ""
    Write-Host "==================================================" -ForegroundColor Red
    Write-Host " CNAMEBlockListApp BUILD FAILED" -ForegroundColor Red
    Write-Host "==================================================" -ForegroundColor Red
    Write-Host ""
    Write-Host $Message -ForegroundColor Red
    Write-Host ""
    exit 1
}

# Windows PowerShell wraps a native command's stderr in an ErrorRecord, which $ErrorActionPreference
# = "Stop" then turns into a terminating error even when the command succeeded (git and dotnet both
# write progress to stderr). Success is decided by the exit code only.
function Invoke-Native {
    param(
        [string]$Exe,
        [string[]]$Arguments,
        [string]$What
    )

    Write-Info ("> {0} {1}" -f $Exe, ($Arguments -join " "))

    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"

    try {
        & $Exe @Arguments 2>&1 | ForEach-Object { Write-Host $_ }
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previous
    }

    if ($code -ne 0) {
        Fail ("{0} failed with exit code {1}. See the output above for the actual error." -f $What, $code)
    }
}

# Same protection for native commands whose output is captured rather than displayed.
function Get-NativeOutput {
    param(
        [string]$Exe,
        [string[]]$Arguments
    )

    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"

    try {
        $output = & $Exe @Arguments 2>&1
        return @($output | ForEach-Object { $_.ToString() })
    }
    finally {
        $ErrorActionPreference = $previous
    }
}

# ------------------------------------------------------------------------------------------------
# 1. Git
# ------------------------------------------------------------------------------------------------
Write-Step "Checking Git"

$git = Get-Command git -ErrorAction SilentlyContinue
if ($null -eq $git) {
    Fail "Git was not found on PATH. Install Git for Windows from https://git-scm.com/download/win and re-run this script."
}
Write-Ok ("{0} ({1})" -f ((Get-NativeOutput -Exe "git" -Arguments @("--version")) -join ""), $git.Source)

# ------------------------------------------------------------------------------------------------
# 2. .NET SDK (must be the x64 install, not the x86 one)
# ------------------------------------------------------------------------------------------------
Write-Step "Checking .NET SDK (x64)"

$DotNet = Join-Path $env:ProgramFiles "dotnet\dotnet.exe"

if (-not (Test-Path $DotNet)) {
    Fail ("The x64 .NET SDK was not found at '{0}'.`nDownload the x64 .NET {1} SDK from https://dotnet.microsoft.com/download/dotnet/{1}.0 and install it.`nNote: the x86 SDK under 'C:\Program Files (x86)\dotnet' cannot be used to build this app." -f $DotNet, $RequiredSdkMajor)
}

Write-Ok ("Using {0}" -f $DotNet)

$arch = (Get-NativeOutput -Exe $DotNet -Arguments @("--info") | Select-String -Pattern '^\s*Architecture:\s*(.+)$' | Select-Object -First 1)
if ($null -ne $arch) {
    $archValue = $arch.Matches[0].Groups[1].Value.Trim()
    if ($archValue -ne "x64") {
        Fail ("'{0}' reports architecture '{1}' but x64 is required." -f $DotNet, $archValue)
    }
    Write-Ok ("Architecture: {0}" -f $archValue)
}

# ------------------------------------------------------------------------------------------------
# 3. .NET 10 SDK present
# ------------------------------------------------------------------------------------------------
Write-Step ("Checking for a .NET {0} SDK" -f $RequiredSdkMajor)

$sdkLines = Get-NativeOutput -Exe $DotNet -Arguments @("--list-sdks")
if ($LASTEXITCODE -ne 0) {
    Fail ("'{0} --list-sdks' failed." -f $DotNet)
}

$matchingSdk = $null
foreach ($line in $sdkLines) {
    if ($line -match ("^{0}\.\d+\.\d+" -f $RequiredSdkMajor)) {
        $matchingSdk = $line
    }
}

if ($null -eq $matchingSdk) {
    Fail (".NET {0} SDK was not found. Installed SDKs:`n{1}`n`nInstall the .NET {0} SDK (x64) from https://dotnet.microsoft.com/download/dotnet/{0}.0" -f $RequiredSdkMajor, ($sdkLines -join "`n"))
}

Write-Ok ("Found SDK: {0}" -f $matchingSdk.Trim())

# ------------------------------------------------------------------------------------------------
# 4. Technitium sources
# ------------------------------------------------------------------------------------------------
Write-Step "Preparing the official Technitium sources"

if (-not (Test-Path $ExternalDir)) {
    New-Item -ItemType Directory -Path $ExternalDir -Force | Out-Null
}

function Sync-Repository {
    param(
        [string]$Path,
        [string]$Url,
        [string]$Name
    )

    if (Test-Path (Join-Path $Path ".git")) {
        if ($SkipRepoUpdate) {
            Write-Info ("{0}: update skipped (-SkipRepoUpdate)" -f $Name)
        }
        else {
            Write-Info ("{0}: updating" -f $Name)
            Invoke-Native -Exe "git" -Arguments @("-C", $Path, "fetch", "--depth", "1", "origin", "HEAD") -What ("git fetch for " + $Name)
            Invoke-Native -Exe "git" -Arguments @("-C", $Path, "reset", "--hard", "FETCH_HEAD") -What ("git reset for " + $Name)
        }
    }
    elseif (Test-Path $Path) {
        Fail ("'{0}' exists but is not a git clone of {1}. Remove it and re-run." -f $Path, $Url)
    }
    else {
        Write-Info ("{0}: cloning" -f $Name)
        Invoke-Native -Exe "git" -Arguments @("clone", "--depth", "1", $Url, $Path) -What ("git clone for " + $Name)
    }

    $commit = (Get-NativeOutput -Exe "git" -Arguments @("-C", $Path, "log", "-1", "--format=%h %ad %s", "--date=short")) -join ""
    Write-Ok ("{0} @ {1}" -f $Name, $commit)
}

Sync-Repository -Path $LibraryDir   -Url $LibraryRepoUrl   -Name "TechnitiumLibrary"
Sync-Repository -Path $DnsServerDir -Url $DnsServerRepoUrl -Name "DnsServer"

# ------------------------------------------------------------------------------------------------
# 5. TechnitiumLibrary dependencies
# ------------------------------------------------------------------------------------------------
Write-Step "Building the required TechnitiumLibrary projects"

# Only TechnitiumLibrary.Net is needed; it pulls in TechnitiumLibrary and TechnitiumLibrary.IO.
# Building the whole solution would also build BitTorrent/Tor/UPnP/Mail which this app does not use.
Invoke-Native -Exe $DotNet -Arguments @(
    "build",
    (Join-Path $LibraryDir "TechnitiumLibrary.Net\TechnitiumLibrary.Net.csproj"),
    "-c", "Release",
    "--nologo",
    "-v", "minimal"
) -What "TechnitiumLibrary.Net build"

foreach ($dll in @("TechnitiumLibrary.dll", "TechnitiumLibrary.IO.dll", "TechnitiumLibrary.Net.dll")) {
    $dllPath = Join-Path $LibraryDir ("bin\" + $dll)
    if (-not (Test-Path $dllPath)) {
        Fail ("Expected '{0}' after building TechnitiumLibrary but it is missing." -f $dllPath)
    }
}

Write-Ok "TechnitiumLibrary binaries are in external\TechnitiumLibrary\bin"

# ------------------------------------------------------------------------------------------------
# 6. Build the app
# ------------------------------------------------------------------------------------------------
Write-Step ("Building {0}" -f $AppName)

Invoke-Native -Exe $DotNet -Arguments @(
    "build", $SrcProject,
    "-c", $Configuration,
    "--nologo",
    "-v", "minimal"
) -What ($AppName + " build")

$BuildOutput = Join-Path $RepoRoot ("src\CNAMEBlockListApp\bin\" + $Configuration)

foreach ($required in @("$AppName.dll", "$AppName.deps.json", "dnsApp.config", "TechnitiumLibrary.IO.dll")) {
    if (-not (Test-Path (Join-Path $BuildOutput $required))) {
        Fail ("Build output is missing '{0}' in '{1}'." -f $required, $BuildOutput)
    }
}

Write-Ok ("Build output: {0}" -f $BuildOutput)

# ------------------------------------------------------------------------------------------------
# 7. Tests
# ------------------------------------------------------------------------------------------------
Write-Step "Running the test suite"

if ($SkipTests) {
    Write-Info "Skipped (-SkipTests)"
}
else {
    Invoke-Native -Exe $DotNet -Arguments @(
        "test", $TestProject,
        "-c", $Configuration,
        "--nologo",
        "-v", "minimal",
        "--filter", "Category!=Package"
    ) -What "unit tests"

    Write-Ok "Unit tests passed"
}

# ------------------------------------------------------------------------------------------------
# 8. Stage the package
# ------------------------------------------------------------------------------------------------
Write-Step "Staging the app package"

if (Test-Path $StagingDir) {
    Remove-Item -Recurse -Force $StagingDir
}

New-Item -ItemType Directory -Path $StagingDir -Force | Out-Null

# A Technitium app package is a flat ZIP extracted straight into the app folder. The DNS server
# discovers the app assembly by scanning for "*.deps.json", so the deps.json must be present and
# must sit next to its DLL at the archive root. Debug symbols are not shipped.
$PackageFiles = @(
    "$AppName.dll",
    "$AppName.deps.json",
    "TechnitiumLibrary.IO.dll",
    "dnsApp.config"
)

foreach ($file in $PackageFiles) {
    Copy-Item -Path (Join-Path $BuildOutput $file) -Destination (Join-Path $StagingDir $file) -Force
}

$AppReadme = Join-Path $RepoRoot "src\CNAMEBlockListApp\README.md"
if (Test-Path $AppReadme) {
    Copy-Item -Path $AppReadme -Destination (Join-Path $StagingDir "README.md") -Force
}

foreach ($file in Get-ChildItem -Path $StagingDir -File) {
    Write-Info ("{0,-32} {1,10:N0} bytes" -f $file.Name, $file.Length)
}

# ------------------------------------------------------------------------------------------------
# 9. Verify the staged manifest
# ------------------------------------------------------------------------------------------------
Write-Step "Verifying the package manifest"

$DepsPath = Join-Path $StagingDir "$AppName.deps.json"
$deps = Get-Content -Raw -Path $DepsPath | ConvertFrom-Json

$targetName = ".NETCoreApp,Version=v10.0"
$target = $deps.targets.$targetName
if ($null -eq $target) {
    Fail ("deps.json does not contain the expected target '{0}'." -f $targetName)
}

$runtimeDllFound = $false
foreach ($library in $target.PSObject.Properties) {
    $runtime = $library.Value.PSObject.Properties | Where-Object { $_.Name -eq "runtime" }
    if ($null -ne $runtime) {
        foreach ($file in $runtime.Value.PSObject.Properties) {
            if ($file.Name -eq "$AppName.dll") {
                $runtimeDllFound = $true
            }
        }
    }
}

if (-not $runtimeDllFound) {
    Fail ("deps.json does not declare '{0}.dll' as a runtime assembly; the DNS server would not load the app." -f $AppName)
}

Write-Ok "deps.json declares the app assembly"

# the shipped config must parse after comments are stripped, exactly like the app parses it
$ConfigPath = Join-Path $StagingDir "dnsApp.config"
$configText = Get-Content -Raw -Path $ConfigPath

# the app parses the config with JsonCommentHandling.Skip and AllowTrailingCommas, so normalize both
# away before handing it to ConvertFrom-Json, which supports neither
$configNormalized = [System.Text.RegularExpressions.Regex]::Replace($configText, '(?m)^\s*//.*$', '')
$configNormalized = [System.Text.RegularExpressions.Regex]::Replace($configNormalized, ',(\s*[}\]])', '$1')

try {
    $config = $configNormalized | ConvertFrom-Json
}
catch {
    Fail ("dnsApp.config is not valid JSON: {0}" -f $_.Exception.Message)
}

if ([string]::IsNullOrWhiteSpace($config.blockingCNAME)) {
    Fail "dnsApp.config does not define 'blockingCNAME'."
}

Write-Ok ("dnsApp.config is valid (blockingCNAME = {0})" -f $config.blockingCNAME)

# ------------------------------------------------------------------------------------------------
# 10. Create the ZIP
# ------------------------------------------------------------------------------------------------
Write-Step "Creating the installable ZIP"

if (Test-Path $PackagePath) {
    Remove-Item -Force $PackagePath
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($StagingDir, $PackagePath, [System.IO.Compression.CompressionLevel]::Optimal, $false)

if (-not (Test-Path $PackagePath)) {
    Fail "The ZIP was not created."
}

$packageSize = (Get-Item $PackagePath).Length
Write-Ok ("{0} ({1:N0} bytes)" -f $PackagePath, $packageSize)

# ------------------------------------------------------------------------------------------------
# 11. Verify the ZIP by loading it the way the DNS server does
# ------------------------------------------------------------------------------------------------
Write-Step "Verifying the ZIP loads as a DNS app"

$env:CNAMEBLOCKLIST_PACKAGE = $PackagePath

Invoke-Native -Exe $DotNet -Arguments @(
    "test", $TestProject,
    "-c", $Configuration,
    "--nologo",
    "-v", "minimal",
    "--filter", "Category=Package"
) -What "package verification tests"

Write-Ok "The package loads, instantiates and answers blocked queries with a CNAME"

# ------------------------------------------------------------------------------------------------
# Done
# ------------------------------------------------------------------------------------------------
Write-Host ""
Write-Host "==================================================" -ForegroundColor Green
Write-Host " CNAMEBlockListApp BUILD SUCCESS" -ForegroundColor Green
Write-Host "==================================================" -ForegroundColor Green
Write-Host ""
Write-Host "Package:"
Write-Host $PackagePath
Write-Host ""
Write-Host "Install:"
Write-Host "Technitium -> Apps -> Install App -> Upload"
Write-Host ""
