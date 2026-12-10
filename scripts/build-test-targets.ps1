# Builds the 5 probe test targets from the single cmd/probetarget source.
# Output goes to build/bin/test-targets/, which is ignored by git.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path $root "build\bin\test-targets"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$names = @(
    "target-env-proxy",
    "target-arg-proxy",
    "target-sysproxy",
    "target-direct-bypass",
    "target-mixed-child"
)

Push-Location $root
try {
    foreach ($name in $names) {
        $target = Join-Path $outDir "$name.exe"
        & go build -o $target ./cmd/probetarget
        if ($LASTEXITCODE -ne 0) {
            throw "go build failed for $name"
        }
    }
}
finally {
    Pop-Location
}

$built = Get-ChildItem -Path $outDir -Filter *.exe
if ($built.Count -ne $names.Count) {
    throw "expected $($names.Count) test targets, found $($built.Count)"
}
$built | Select-Object Name, Length | Format-Table -AutoSize
