param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$Version,

    [ValidatePattern('^v\d+\.\d+\.\d+$')]
    [string]$ActionTag = "",

    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$vTag = "v$Version"

function Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function Ok($msg) { Write-Host "  [OK] $msg" -ForegroundColor Green }

function Write-Utf8NoBom($path, $text) {
    [System.IO.File]::WriteAllText($path, $text, $utf8NoBom)
}

function Exec-Git($repo, [string[]]$gitArgs) {
    if ($DryRun) {
        Write-Host "  [DRY-RUN] git -C $repo $($gitArgs -join ' ')" -ForegroundColor DarkGray
        return
    }
    & git -C $repo @gitArgs
    if ($LASTEXITCODE -ne 0) { throw "git failed in ${repo}: $($gitArgs -join ' ')" }
}

function Remote-TagExists($repo, $tag) {
    $prev = $ErrorActionPreference; $ErrorActionPreference = "Continue"; $out = & git -C $repo ls-remote --tags origin "refs/tags/$tag" 2>$null; $ErrorActionPreference = $prev
    return [bool]($out -and $out.Trim().Length -gt 0)
}

function Commit-And-Push-IfDirty($repo, $msg) {
    $dirty = & git -C $repo status --porcelain
    if (-not $dirty) {
        Ok "No changes to commit in $(Split-Path -Leaf $repo)"
        return
    }
    Exec-Git $repo @("add", "-A")
    Exec-Git $repo @("commit", "-m", $msg)
    Exec-Git $repo @("push")
}

foreach ($cmd in @("git", "cargo", "wasm-pack")) {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
        throw "Required tool '$cmd' not found on PATH."
    }
}

Step "1/6 Rebuilding WASM and syncing both sandboxes"
Push-Location "$root\gardawg"
try {
    & wasm-pack build wasm-sandbox --target web --out-dir ../target/wasm-pkg
    if ($LASTEXITCODE -ne 0) { throw "wasm-pack build failed" }
} finally {
    Pop-Location
}

$wasmOut = "$root\gardawg\target\wasm-pkg"
$gi = "$wasmOut\.gitignore"
if (Test-Path $gi) { Remove-Item $gi -Force }

foreach ($dest in @("$root\gardawg\docs\pkg", "$root\oceans-niagara.github.io\see-your-data\pkg")) {
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Copy-Item "$wasmOut\*" $dest -Recurse -Force
    Ok "Synced WASM pkg -> $($dest.Replace($root + '\',''))"
}

Step "2/6 Bumping gardawg to $Version and verifying tests + Cargo.lock + sandboxes"
$rootCargo = "$root\gardawg\Cargo.toml"
$coreCargo = "$root\gardawg\crates\gardawg-core\Cargo.toml"

$rc = [System.IO.File]::ReadAllText($rootCargo)
$rc = [regex]::Replace($rc, '(?m)^(version\s*=\s*")[^"]+(")', "`${1}$Version`$2", 1)
$rc = [regex]::Replace($rc, '(?m)^(gardawg-core\s*=\s*\{\s*version\s*=\s*")[^"]+(")', "`${1}$Version`$2", 1)
Write-Utf8NoBom $rootCargo $rc

$cc = [System.IO.File]::ReadAllText($coreCargo)
$cc = [regex]::Replace($cc, '(?m)^(version\s*=\s*")[^"]+(")', "`${1}$Version`$2", 1)
Write-Utf8NoBom $coreCargo $cc

& "$root\gardawg\scripts\verify-sandboxes.ps1"

Push-Location "$root\gardawg"
try {
    & cargo check --workspace --locked
    if ($LASTEXITCODE -ne 0) { throw "cargo check --workspace --locked failed" }
} finally {
    Pop-Location
}

Commit-And-Push-IfDirty "$root\oceans-niagara.github.io" "chore: sync v$Version audit UI & WASM"
Commit-And-Push-IfDirty "$root\gardawg" "chore: release $vTag"

if (Remote-TagExists "$root\gardawg" $vTag) {
    Ok "Tag $vTag already exists on Oceans-Niagara/gardawg"
} else {
    Exec-Git "$root\gardawg" @("tag", $vTag)
    Exec-Git "$root\gardawg" @("push", "origin", $vTag)
}

Step "3/6 Waiting for $vTag release assets (SHA256SUMS) & crates.io gardawg-core=$Version"
$sumsDir = Join-Path $env:TEMP "gardawg-release-$Version"
New-Item -ItemType Directory -Force -Path $sumsDir | Out-Null
$sumsFile = Join-Path $sumsDir "SHA256SUMS"

if ($DryRun) {
    Write-Host "  [DRY-RUN] Would poll GitHub Release $vTag for SHA256SUMS and crates.io for gardawg-core $Version" -ForegroundColor DarkGray
} else {
    $deadline = (Get-Date).AddMinutes(45)
    while ($true) {
        if ((Get-Date) -gt $deadline) { throw "Timed out waiting for GitHub Release SHA256SUMS" }
        $dlOk = $false
        try { Invoke-WebRequest -Uri "https://github.com/Oceans-Niagara/gardawg/releases/download/$vTag/SHA256SUMS" -OutFile $sumsFile -UseBasicParsing; $dlOk = $true } catch {}
        if ($dlOk -and (Test-Path $sumsFile)) {
            $sumsContent = Get-Content $sumsFile -Raw
            if ($sumsContent -match "gardawg-linux-x86_64" -and
                $sumsContent -match "gardawg-macos-arm64" -and
                $sumsContent -match "gardawg-macos-x86_64" -and
                $sumsContent -match "gardawg-windows-x86_64\.exe") {
                Ok "Downloaded SHA256SUMS with all 4 open binaries"
                break
            }
        }
        Write-Host "  Waiting 20s for gardawg CI build + SHA256SUMS..."
        Start-Sleep -Seconds 20
    }

    $headers = @{ "User-Agent" = "gardawg-release-orchestrator (connect@oceansniagara.com)" }
    while ($true) {
        if ((Get-Date) -gt $deadline) { throw "Timed out waiting for gardawg-core $Version on crates.io" }
        try {
            $crate = Invoke-RestMethod -Uri "https://crates.io/api/v1/crates/gardawg-core/$Version" -Headers $headers
            if ($crate.version.num -eq $Version) {
                Ok "gardawg-core $Version is live on crates.io"
                break
            }
        } catch { }
        Write-Host "  Waiting 15s for crates.io gardawg-core $Version..."
        Start-Sleep -Seconds 15
    }
}

Step "4/6 Updating gardawg-pro to gardawg-core $Version + cargo check + tag $vTag"
if ($DryRun) {
    Write-Host "  [DRY-RUN] Would bump gardawg-pro, retry 'cargo update -p gardawg-core', run 'cargo check' + '--features gui', commit & tag $vTag" -ForegroundColor DarkGray
} else {
    $proCargo = "$root\gardawg-pro\Cargo.toml"
    $pc = [System.IO.File]::ReadAllText($proCargo)
    $pc = [regex]::Replace($pc, '(?m)^(version\s*=\s*")[^"]+(")', "`${1}$Version`$2", 1)
    $pc = [regex]::Replace($pc, '(?m)^(gardawg-core\s*=\s*")[^"]+(")', "`${1}$Version`$2", 1)
    Write-Utf8NoBom $proCargo $pc

    Push-Location "$root\gardawg-pro"
    try {
        $indexDeadline = (Get-Date).AddMinutes(10)
        while ($true) {
            if ((Get-Date) -gt $indexDeadline) { throw "Timed out waiting for crates.io sparse index in gardawg-pro" }
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                & cargo update -p gardawg-core *>$null
                $metaJson = & cargo metadata --format-version 1 2>$null
            } finally {
                $ErrorActionPreference = $prevEap
            }
            $resolved = ($metaJson | ConvertFrom-Json).packages |
                Where-Object { $_.name -eq "gardawg-core" } | Select-Object -ExpandProperty version -First 1
            if ($resolved -eq $Version) {
                Ok "gardawg-pro Cargo.lock resolved gardawg-core $Version"
                break
            }
            Write-Host "  crates.io index not propagated yet (got $resolved), retrying in 15s..."
            Start-Sleep -Seconds 15
        }
        & cargo check --workspace
        if ($LASTEXITCODE -ne 0) { throw "gardawg-pro cargo check failed" }
        & cargo check --features gui
        if ($LASTEXITCODE -ne 0) { throw "gardawg-pro cargo check --features gui failed" }
        Ok "gardawg-pro cargo check (headless + gui) passed"
    } finally {
        Pop-Location
    }
}

Commit-And-Push-IfDirty "$root\gardawg-pro" "chore: bump gardawg-core to $Version ($vTag)"
if (Remote-TagExists "$root\gardawg-pro" $vTag) {
    Ok "Tag $vTag already exists on gardawg-pro"
} else {
    Exec-Git "$root\gardawg-pro" @("tag", $vTag)
    Exec-Git "$root\gardawg-pro" @("push", "origin", $vTag)
}

Step "5/6 Updating gardawg-action & gardawg-check-action ($vTag checksums + floating v1 tags)"
foreach ($repoName in @("gardawg-action", "gardawg-check-action")) {
    $repoDir = "$root\$repoName"
    $repoTag = if ($repoName -eq "gardawg-action") { $ActionTag } else { "" }
if (-not $repoTag) {
    $latestAct = (& git -C $repoDir tag -l "v1.*.*" --sort=-v:refname | Select-Object -First 1)
    if ($latestAct -match '^v1\.(\d+)\.\d+$') {
        $nextMinor = [int]$Matches[1] + 1
        $repoTag = "v1.$nextMinor.0"
    } else {
        throw "Could not infer next ActionTag from '$latestAct'. Pass -ActionTag v1.x.0."
    }
}
Ok "Target gardawg-action tag: $repoTag (and floating v1)"

if (-not $DryRun) {
    $hashMap = @{}
    foreach ($line in (Get-Content $sumsFile)) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            $hashMap[$Matches[2]] = $Matches[1].ToLowerInvariant()
        }
    }
    $needed = @("gardawg-linux-x86_64", "gardawg-macos-arm64", "gardawg-macos-x86_64", "gardawg-windows-x86_64.exe")
    foreach ($a in $needed) { if (-not $hashMap.ContainsKey($a)) { throw "Missing $a in SHA256SUMS" } }

    $actionYmlPath = "$root\gardawg-action\action.yml"
    $ay = [System.IO.File]::ReadAllText($actionYmlPath)
    $ayLf = $ay -replace "`r`n", "`n"
    $ayLf = [regex]::Replace($ayLf, "(?m)^(\s+default:\s*')v\d+\.\d+\.\d+(')", "`${1}$vTag`$2")

    if (-not $ayLf.Contains("${vTag}:gardawg-linux-x86_64)")) {
        $newArms = @"
          ${vTag}:gardawg-linux-x86_64)
            sha=$($hashMap['gardawg-linux-x86_64']) ;;
          ${vTag}:gardawg-macos-arm64)
            sha=$($hashMap['gardawg-macos-arm64']) ;;
          ${vTag}:gardawg-macos-x86_64)
            sha=$($hashMap['gardawg-macos-x86_64']) ;;
          ${vTag}:gardawg-windows-x86_64.exe)
            sha=$($hashMap['gardawg-windows-x86_64.exe']) ;;
"@ -replace "`r`n", "`n"
        $anchor = '        case "${GARDAWG_VERSION}:${asset}" in' + "`n"
        if (-not $ayLf.Contains($anchor)) { throw "case anchor not found in action.yml" }
        $ayLf = $ayLf.Replace($anchor, $anchor + $newArms)
    }

    $pins = ([regex]::Matches($ayLf, '(v\d+\.\d+\.\d+):gardawg-linux-x86_64') | ForEach-Object { $_.Groups[1].Value }) | Sort-Object { [version]($_.TrimStart('v')) }
    $pinListText = if ($pins.Count -gt 1) { ($pins[0..($pins.Count-2)] -join ', ') + " and " + $pins[-1] } else { $pins -join '' }
    $ayLf = [regex]::Replace($ayLf, 'this action pins checksums for [^")]+', "this action pins checksums for $pinListText")
    if ($ay.Contains("`r`n")) { $ayLf = $ayLf -replace "`n", "`r`n" }
    Write-Utf8NoBom $actionYmlPath $ayLf

    $readmePath = "$root\gardawg-action\README.md"
    $rm = [System.IO.File]::ReadAllText($readmePath)
    $pinTicks = ($pins | ForEach-Object { "``$_``" }) -join ', '
    $rm = [regex]::Replace(
        $rm,
        '(?m)^\| `version` \| `v[^`]+` \| Release to run \([^)]+\);',
        "| ``version`` | ``$vTag`` | Release to run ($pinTicks pinned);"
    )
    Write-Utf8NoBom $readmePath $rm
}

Commit-And-Push-IfDirty $repoDir "chore: pin gardawg $vTag ($repoTag)"
if (Remote-TagExists $repoDir $repoTag) {
    Ok "Tag $repoTag already exists on gardawg-action"
} else {
    Exec-Git $repoDir @("tag", $repoTag)
    Exec-Git $repoDir @("push", "origin", $repoTag)
}
Exec-Git $repoDir @("tag", "-f", "v1")
Exec-Git $repoDir @("push", "-f", "origin", "v1")

}

Step "6/6 Release orchestration complete ($vTag -> v1)"
Write-Host "  Verify demo CI: https://github.com/Oceans-Niagara/gardawg-zephyr-demo/actions" -ForegroundColor Gray