# Builds the WinUI 3 front-end (MifareLinuxTool.exe) and the Rust core (yamt.dll) on Windows.
#
#   .\build.ps1                  release build (no simulator)
#   .\build.ps1 -Simulator       QA build with the test simulator compiled in
#
# Requirements: Rust toolchain (MSVC target), .NET 8 SDK, Windows 10 1809+ SDK.
param(
    [switch]$Simulator,
    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64"
)

$ErrorActionPreference = "Stop"

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root = Resolve-Path (Join-Path $Here "..\..")
$CargoTarget = if ($Arch -eq "arm64") { "aarch64-pc-windows-msvc" } else { "x86_64-pc-windows-msvc" }
$DotnetRid = "win-$Arch"
$DotnetPlatform = if ($Arch -eq "arm64") { "ARM64" } else { "x64" }

$CargoArgs = @("build", "--release", "--manifest-path", (Join-Path $Root "Cargo.toml"), "--target", $CargoTarget)
if ($Simulator) {
    # Keep simulator-enabled QA builds out of the release target directory.
    $CargoTargetDir = Join-Path $Here "build\cargo-sim"
    $CargoArgs += @("--features", "simulator", "--target-dir", $CargoTargetDir)
    $NativeDir = Join-Path $CargoTargetDir "$CargoTarget\release"
} else {
    $NativeDir = Join-Path $Root "target\$CargoTarget\release"
}

Write-Host "==> Building Rust core ($CargoTarget)"
& cargo @CargoArgs
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

$PublishDir = Join-Path $Here "build\publish-$Arch"
if (Test-Path $PublishDir) { Remove-Item -Recurse -Force $PublishDir }

Write-Host "==> Publishing WinUI 3 app ($DotnetRid)"
& dotnet publish (Join-Path $Here "YamtGui.csproj") `
    -c Release `
    -r $DotnetRid `
    -p:Platform=$DotnetPlatform `
    -p:WindowsAppSDKSelfContained=true `
    -p:SelfContained=true `
    -o $PublishDir
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed" }

Copy-Item (Join-Path $NativeDir "yamt.dll") (Join-Path $PublishDir "yamt.dll") -Force
if (Test-Path (Join-Path $NativeDir "yamt.pdb")) {
    Copy-Item (Join-Path $NativeDir "yamt.pdb") (Join-Path $PublishDir "yamt.pdb") -Force
}

Write-Host "Built $PublishDir\MifareLinuxTool.exe"
