$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
& cmd.exe /c (Join-Path $projectRoot 'setup.cmd')
exit $LASTEXITCODE
