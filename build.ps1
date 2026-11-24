# Build chomp.exe (recompiled guest code genchomp\ + Win64 runtime rt\) with MSVC (x64).
# usage: powershell -ExecutionPolicy Bypass -File build.ps1 [-GenOnly] [-Debug]
# Run `python tools\recomp.py bin\chomp.elf genchomp` first.
param([switch] $GenOnly, [switch] $Debug)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

# Import the x64 MSVC environment once per PowerShell session.
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vs) { throw 'MSVC x64 tools not found' }
    $bat = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
    cmd /c "`"$bat`" >nul 2>&1 && set" | ForEach-Object {
        if ($_ -match '^([^=]+)=(.*)$') { Set-Item "env:$($Matches[1])" $Matches[2] }
    }
}

$CF = @('/nologo', '/c', '/W0', '/GS-', '/Gy', '/bigobj', '/std:c17', '/MP', '/we4013')
if ($Debug) { $CF += @('/Od', '/Zi') } else { $CF += @('/O2', '/Zi') }
$hdrTime = @(Get-ChildItem rt\*.h, genchomp\*.h | ForEach-Object LastWriteTime) | Sort-Object | Select-Object -Last 1

function Compile($srcs, $objdir) {
    New-Item -ItemType Directory -Force $objdir | Out-Null
    $todo = @()
    foreach ($s in $srcs) {
        $o = Join-Path $objdir ($s.BaseName + '.obj')
        if ((Test-Path $o) -and (Get-Item $o).LastWriteTime -gt $s.LastWriteTime -and (Get-Item $o).LastWriteTime -gt $hdrTime) { continue }
        $todo += $s.FullName
    }
    if (-not $todo) { return }
    & cl.exe @CF "/Fo$objdir\" "/Fd$objdir\vc.pdb" @todo
    if ($LASTEXITCODE) { throw "compile failed in $objdir" }
}

if (-not (Test-Path genchomp\dispatch.c)) { throw 'genchomp missing: python tools\recomp.py bin\chomp.elf genchomp' }
Compile (Get-ChildItem genchomp\*.c) 'build\obj\gen'
if ($GenOnly) { 'generated code compiled'; return }
Compile (Get-ChildItem rt\*.c) 'build\obj\rt'
& link.exe /nologo /DEBUG /INCREMENTAL:NO /OUT:build\chomp.exe /PDB:build\chomp.pdb /SUBSYSTEM:CONSOLE /STACK:67108864 `
    (Get-ChildItem build\obj\gen\*.obj).FullName (Get-ChildItem build\obj\rt\*.obj).FullName `
    opengl32.lib gdi32.lib user32.lib winmm.lib ws2_32.lib ole32.lib windowscodecs.lib dbghelp.lib
if ($LASTEXITCODE) { throw 'link failed' }

# Install next to the assets, where the original binary lived (game\chomp).
if (Test-Path game) {
    Copy-Item build\chomp.exe, build\chomp.pdb game\ -Force
    'built build\chomp.exe, installed to game\chomp.exe'
} else {
    'built build\chomp.exe (no game\ folder: copy chomp.exe and chomp.pdb into the game folder)'
}

