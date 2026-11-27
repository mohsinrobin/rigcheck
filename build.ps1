# Builds RigCheck.exe. The GNU Rust toolchain needs WinLibs (as/dlltool) on PATH.
$winlibs = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.MSVCRT*\mingw64\bin" | Select-Object -First 1
$env:PATH = "$env:USERPROFILE\.cargo\bin;$($winlibs.FullName);$env:PATH"
Set-Location $PSScriptRoot
cargo test; if (-not $?) { exit 1 }
cargo build --release; if (-not $?) { exit 1 }
Copy-Item target\release\rigcheck.exe RigCheck.exe -Force
"Built $PSScriptRoot\RigCheck.exe"
