# Builds the WinUI 3 front-end (MifareRustTool.exe) and the Rust core (yamt.dll) on Windows.
# The published app is a single self-contained EXE with yamt.dll bundled inside.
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

$YamtDll = Join-Path $NativeDir "yamt.dll"
if (-not (Test-Path $YamtDll)) { throw "yamt.dll not found at $YamtDll" }

$PublishDir = Join-Path $Here "build\publish-$Arch"
if (Test-Path $PublishDir) { Remove-Item -Recurse -Force $PublishDir }

Write-Host "==> Publishing single-file WinUI 3 app ($DotnetRid)"
& dotnet publish (Join-Path $Here "YamtGui.csproj") `
    -c Release `
    -r $DotnetRid `
    -p:Platform=$DotnetPlatform `
    -p:WindowsAppSDKSelfContained=true `
    -p:SelfContained=true `
    -p:PublishSingleFile=true `
    -p:IncludeAllContentForSelfExtract=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:YamtNativeDir="$NativeDir" `
    -o $PublishDir
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed" }

$Exe = Join-Path $PublishDir "MifareRustTool.exe"
if (-not (Test-Path $Exe)) { throw "MifareRustTool.exe not found in $PublishDir" }
if (Test-Path (Join-Path $PublishDir "yamt.dll")) {
    throw "yamt.dll was left loose in the publish directory instead of being bundled"
}

# A single-file publish can still leave PDBs alongside the EXE. Keep the
# publish folder strictly single-file so the artifact is the standalone EXE.
$Extra = Get-ChildItem $PublishDir -Force | Where-Object {
    $_.Name -ne "MifareRustTool.exe" -and $_.Extension -ne ".pdb"
}
if ($Extra) {
    throw "Unexpected files in single-file publish output: $($Extra.Name -join ', ')"
}
Get-ChildItem $PublishDir -File -Filter "*.pdb" | Remove-Item -Force

Write-Host "Built $Exe (single-file, yamt.dll bundled)"
