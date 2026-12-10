$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

Write-Host "==> 1/3 Running cargo test --workspace..." -ForegroundColor Cyan
Push-Location "$root\gardawg"
try {
    cargo test --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }
} finally {
    Pop-Location
}

Write-Host "==> 2/3 Checking WASM + JS pkg parity..." -ForegroundColor Cyan
$pkgA = "$root\gardawg\docs\pkg"
$pkgB = "$root\oceans-niagara.github.io\see-your-data\pkg"
foreach ($f in @("linkguard_wasm_bg.wasm", "linkguard_wasm.js")) {
    $ha = (Get-FileHash "$pkgA\$f" -Algorithm SHA256).Hash
    $hb = (Get-FileHash "$pkgB\$f" -Algorithm SHA256).Hash
    if ($ha -ne $hb) { throw "Hash mismatch for $f ($ha != $hb). Rebuild & sync WASM." }
    Write-Host "  OK $f ($($ha.Substring(0,12)))" -ForegroundColor Green
}

Write-Host "==> 3/3 Checking HTML/JS DOM ID parity..." -ForegroundColor Cyan
function Check-DomIds($htmlPath, $jsPath) {
    $html = Get-Content $htmlPath -Raw
    $js = Get-Content $jsPath -Raw
    $htmlIds = [regex]::Matches($html, 'id=["'']([^"'']+)["'']') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
    $jsIds = [regex]::Matches($js, '(?:getElementById|el|\$)\(["'']([^"'']+)["'']\)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
    $missing = $jsIds | Where-Object { $_ -notin $htmlIds }
    if ($missing) {
        throw "DOM IDs referenced in $jsPath missing from ${htmlPath}: $($missing -join ', ')"
    }
    Write-Host "  OK $($jsIds.Count) IDs verified in $(Split-Path -Leaf $jsPath)" -ForegroundColor Green
}
Check-DomIds "$root\gardawg\docs\sandbox.html" "$root\gardawg\docs\sandbox.js"
Check-DomIds "$root\oceans-niagara.github.io\see-your-data\index.html" "$root\oceans-niagara.github.io\see-your-data\audit-ui.js"
Write-Host "`nALL SANDBOX & CORE CHECKS PASSED." -ForegroundColor Green