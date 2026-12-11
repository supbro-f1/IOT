# Windows runner for the Smart Home IoT OMNeT++ simulation.
# Delegates to run_all.sh inside the OMNeT++ MinGW/MSYS2 (clang64) shell.
# Tested with OMNeT++ 6.5.0 installed at C:\omnetpp-6.5.0;
# edit $OmnetRoot below if your install lives elsewhere.
#
# Usage:  .\run_all.ps1 [build|demo|attacks|rogue|dos|scale|rsa|slow|all]
param(
    [string]$Action = "all",
    [string]$OmnetRoot = "C:\omnetpp-6.5.0"
)

$ErrorActionPreference = "Stop"
$env:MSYS2_NOSTART = "yes"

# Convert C:\omnetpp-6.5.0 -> /c/omnetpp-6.5.0 for the MSYS2 bash.
# (Plain substring logic: -replace scriptblocks behave differently
# between Windows PowerShell 5.1 and PowerShell 7.)
$drive = $OmnetRoot.Substring(0, 1).ToLower()
$rest = $OmnetRoot.Substring(2).Replace('\', '/')
$msysPath = "/$drive$rest"
$inner = "export PATH=`$PATH:$msysPath/bin OMNETPP_ROOT=$msysPath; bash run_all.sh $Action"

& "$OmnetRoot\tools\win32.x86_64\msys2_shell.cmd" -clang64 -defterm -no-start -where $PSScriptRoot -c $inner
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }