$ErrorActionPreference = "Stop"

$REPO_URL = "https://github.com/R-s0n/ars0n-framework-v2.git"
$LATEST_RELEASE_URL = "https://github.com/R-s0n/ars0n-framework-v2/releases/latest"
$API_URL = "https://api.github.com/repos/R-s0n/ars0n-framework-v2/releases/latest"

function Write-Banner {
    Write-Host ""
    Write-Host "  +============================================+" -ForegroundColor Cyan
    Write-Host "  |      Ars0n Framework v2 - Updater          |" -ForegroundColor Cyan
    Write-Host "  +============================================+" -ForegroundColor Cyan
    Write-Host ""
}

function Write-Info    { param($msg) Write-Host "[INFO] $msg" -ForegroundColor Green }
function Write-Warn    { param($msg) Write-Host "[WARN] $msg" -ForegroundColor Yellow }
function Write-Err     { param($msg) Write-Host "[ERROR] $msg" -ForegroundColor Red }

function Test-Prerequisites {
    Write-Info "Checking prerequisites..."

    $dockerPath = Get-Command docker -ErrorAction SilentlyContinue
    if (-not $dockerPath) {
        Write-Err "Docker is not installed. Please install Docker Desktop first."
        exit 1
    }

    $gitPath = Get-Command git -ErrorAction SilentlyContinue
    if (-not $gitPath) {
        Write-Err "Git is not installed. Please install Git first."
        exit 1
    }

    try {
        docker info 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Docker not running" }
    } catch {
        Write-Err "Docker daemon is not running. Please start Docker Desktop."
        exit 1
    }

    Write-Info "All prerequisites met."
}

function Get-LatestVersion {
    Write-Info "Checking latest release tag..."
    $script:LatestTag = ""

    # Prefer the GitHub /releases/latest HTTP redirect so unauthenticated API rate limits do not fail updates.
    try {
        $req = [System.Net.HttpWebRequest]::Create($LATEST_RELEASE_URL)
        $req.AllowAutoRedirect = $false
        $req.Timeout = 10000
        $req.UserAgent = "ars0n-framework-v2-updater"
        $resp = $req.GetResponse()
        $location = $resp.Headers["Location"]
        $resp.Close()
        if ($location -and $location -match "/releases/tag/([^/?#]+)$") {
            $script:LatestTag = $Matches[1]
            Write-Info "Latest release (redirect): $script:LatestTag"
            return
        }
    } catch [System.Net.WebException] {
        if ($_.Exception.Response) {
            $location = $_.Exception.Response.Headers["Location"]
            $_.Exception.Response.Close()
            if ($location -and $location -match "/releases/tag/([^/?#]+)$") {
                $script:LatestTag = $Matches[1]
                Write-Info "Latest release (redirect): $script:LatestTag"
                return
            }
        }
    } catch {
        # Fall through to GitHub API fallback below.
    }

    try {
        $response = Invoke-RestMethod -Uri $API_URL -Method Get -Headers @{ "User-Agent" = "ars0n-framework-v2-updater" } -ErrorAction Stop
        if ($response.tag_name) {
            $script:LatestTag = $response.tag_name
            Write-Info "Latest release (API): $script:LatestTag"
            return
        }
    } catch {
        # Fall through to main branch.
    }

    Write-Warn "Could not determine a published release tag. Falling back to main branch."
    $script:LatestTag = "main"
}

function Resolve-PostgresVolume {
    $script:PgVolume = ""
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $inspected = docker inspect ars0n-framework-v2-db-1 --format '{{range .Mounts}}{{if eq .Type "volume"}}{{if or (eq .Destination "/var/lib/postgresql") (eq .Destination "/var/lib/postgresql/data")}}{{.Name}}{{end}}{{end}}{{end}}' 2>$null
    if ($LASTEXITCODE -eq 0 -and $inspected) {
        $script:PgVolume = ($inspected | Select-Object -First 1).Trim()
    }
    if (-not $script:PgVolume) {
        $labeled = docker volume ls --filter "label=com.docker.compose.volume=postgres_data" --format "{{.Name}}" 2>$null
        if ($LASTEXITCODE -eq 0 -and $labeled) {
            $script:PgVolume = ($labeled | Select-Object -First 1).Trim()
        }
    }
    if (-not $script:PgVolume) {
        docker volume inspect ars0n-framework-v2_postgres_data 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $script:PgVolume = "ars0n-framework-v2_postgres_data"
        }
    }
    $ErrorActionPreference = $prevPref
}

function Detect-PostgresMajorVersion {
    $script:PgDetectedMajor = 0
    $script:PgLayout = ""
    Resolve-PostgresVolume

    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $dbRunning = docker ps --filter "name=^/ars0n-framework-v2-db-1$" --filter "status=running" --format "{{.Names}}" 2>$null
    if ($dbRunning) {
        $verNum = (docker exec ars0n-framework-v2-db-1 psql -U postgres -d ars0n -tAc "SHOW server_version_num;" 2>$null)
        if ($verNum -and ($verNum.Trim() -match '^\d{6}$')) {
            $script:PgDetectedMajor = [int]([int]$verNum.Trim() / 10000)
            $script:PgLayout = "running"
            $ErrorActionPreference = $prevPref
            return
        }
    }

    if ($script:PgVolume) {
        $probeScript = 'if [ -f /pgvol/18/docker/PG_VERSION ]; then echo "18:pg18"; elif [ -f /pgvol/PG_VERSION ]; then printf "%s:legacy-root\n" "$(tr -d "[:space:]" < /pgvol/PG_VERSION)"; elif [ -f /pgvol/data/PG_VERSION ]; then printf "%s:legacy-data\n" "$(tr -d "[:space:]" < /pgvol/data/PG_VERSION)"; fi'
        $probeOut = docker run --rm -v "${script:PgVolume}:/pgvol:ro" alpine:3.21 sh -c $probeScript 2>$null
        if ($probeOut -and ($probeOut.Trim() -match '^(\d+):(.+)$')) {
            $script:PgDetectedMajor = [int]$Matches[1]
            $script:PgLayout = $Matches[2]
        }
    }
    $ErrorActionPreference = $prevPref
}

function Invoke-RunningDatabaseDump {
    param([string]$DestPath)
    $tmpInContainer = "/tmp/ars0n-pre-update.dump"
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    # Dump inside the container and copy out with docker cp so Windows PowerShell 5.1 never
    # corrupts the dump with UTF-16LE redirection.
    docker exec ars0n-framework-v2-db-1 pg_dump -U postgres -d ars0n -Fc -f $tmpInContainer
    $dumpExit = $LASTEXITCODE
    if ($dumpExit -ne 0) {
        $ErrorActionPreference = $prevPref
        return $false
    }
    docker cp "ars0n-framework-v2-db-1:$tmpInContainer" $DestPath
    $cpExit = $LASTEXITCODE
    docker exec ars0n-framework-v2-db-1 rm -f $tmpInContainer 2>$null | Out-Null
    $ErrorActionPreference = $prevPref
    return ($cpExit -eq 0)
}

function Invoke-LegacyVolumeDump {
    param([int]$Major, [string]$Layout, [string]$DestPath)
    $tmpName = "ars0n-pg$Major-migration-dump-$PID"
    $mountDest = if ($Layout -eq "legacy-data") { "/var/lib/postgresql" } else { "/var/lib/postgresql/data" }

    Write-Info "Starting temporary postgres:${Major} container to dump legacy volume $($script:PgVolume)..."
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    docker run -d --name $tmpName -e POSTGRES_PASSWORD=postgres -v "$($script:PgVolume):$mountDest" "postgres:${Major}-alpine" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        $ErrorActionPreference = $prevPref
        return $false
    }

    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        docker exec $tmpName pg_isready -U postgres 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 1
    }

    $ok = $false
    if ($ready) {
        docker exec $tmpName pg_dump -U postgres -d ars0n -Fc -f /tmp/ars0n-legacy.dump
        if ($LASTEXITCODE -eq 0) {
            docker cp "${tmpName}:/tmp/ars0n-legacy.dump" $DestPath
            if ($LASTEXITCODE -eq 0) { $ok = $true }
        }
    }
    docker rm -f $tmpName 2>$null | Out-Null
    $ErrorActionPreference = $prevPref
    return $ok
}

function Backup-StateAndDatabase {
    $timestamp = Get-Date -Format "yyyyMMddHHmmss"
    $script:BackupDir = ".ars0n-backup-$timestamp"
    New-Item -ItemType Directory -Path $script:BackupDir -Force | Out-Null

    if (Test-Path "docker-compose.yml") {
        Copy-Item "docker-compose.yml" "$script:BackupDir\docker-compose.yml"
    }

    if (Test-Path "wordlists") {
        Copy-Item -Recurse "wordlists" "$script:BackupDir\wordlists"
    }

    Detect-PostgresMajorVersion

    # Guard against pre-Dec-2025 beta installations still on PostgreSQL 14-17.
    # Starting PostgreSQL 18 against a PG 14-17 volume creates a separate empty /18/docker cluster
    # and makes existing beta scan data appear lost. Dump first and halt with exact restore steps.
    if ($script:PgDetectedMajor -gt 0 -and $script:PgDetectedMajor -lt 18) {
        $legacyDump = Join-Path $script:BackupDir "ars0n-pg$($script:PgDetectedMajor)-pre-upgrade.dump"
        Write-Warn "Detected legacy PostgreSQL $($script:PgDetectedMajor) database (layout: $($script:PgLayout), volume: $($script:PgVolume))."
        Write-Warn "PostgreSQL 18 cannot read PostgreSQL $($script:PgDetectedMajor) data files in place."
        Write-Info "Creating a full custom-format backup at $legacyDump before stopping..."

        $dumped = $false
        if ($script:PgLayout -eq "running") {
            $dumped = Invoke-RunningDatabaseDump -DestPath $legacyDump
        } elseif ($script:PgVolume) {
            $dumped = Invoke-LegacyVolumeDump -Major $script:PgDetectedMajor -Layout $script:PgLayout -DestPath $legacyDump
        }
        if (-not $dumped) {
            Write-Err "Failed to dump legacy PostgreSQL $($script:PgDetectedMajor) database. Aborting before any changes."
            exit 1
        }

        $volDisplay = if ($script:PgVolume) { $script:PgVolume } else { "ars0n-framework-v2_postgres_data" }
        Write-Host ""
        Write-Info "Legacy PG $($script:PgDetectedMajor) dump saved safely to: $legacyDump"
        Write-Host ""
        Write-Host "To complete the one-time PostgreSQL $($script:PgDetectedMajor) -> 18 migration without losing data:"
        Write-Host "  1. Stop the old stack and remove the legacy volume:"
        Write-Host "       docker compose down"
        Write-Host "       docker volume rm $volDisplay"
        Write-Host "  2. Update the code and build PostgreSQL 18:"
        Write-Host "       git pull; .\build.ps1"
        Write-Host "  3. Restore your backup into the fresh PostgreSQL 18 container:"
        Write-Host "       docker cp `"$legacyDump`" ars0n-framework-v2-db-1:/tmp/restore.dump"
        Write-Host "       docker exec ars0n-framework-v2-db-1 pg_restore -U postgres -d ars0n --clean --if-exists /tmp/restore.dump"
        Write-Host "       docker compose restart api mcp-server"
        Write-Host ""
        exit 0
    }

    # Take a binary-safe custom-format PostgreSQL backup BEFORE stopping containers.
    $dbRunning = docker ps --filter "name=^/ars0n-framework-v2-db-1$" --filter "status=running" --format "{{.Names}}" 2>$null
    if ($dbRunning) {
        $dumpPath = Join-Path $script:BackupDir "ars0n-pre-update.dump"
        Write-Info "Backing up PostgreSQL database to $dumpPath..."
        if (-not (Invoke-RunningDatabaseDump -DestPath $dumpPath)) {
            Write-Err "Database pg_dump failed. Aborting update before stopping containers."
            exit 1
        }
        Write-Info "Database backup completed."
    } else {
        Write-Warn "Database container is not running; skipping pre-update pg_dump."
    }

    Write-Info "Backup saved to $script:BackupDir"
}

function Stop-Containers {
    Write-Info "Stopping running containers..."
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $running = docker ps --filter "name=ars0n-framework" --format "{{.Names}}" 2>$null
    if ($running) {
        docker compose down
        if ($LASTEXITCODE -ne 0) {
            Write-Warn "docker compose down returned exit code $LASTEXITCODE."
        } else {
            Write-Info "Containers stopped."
        }
    } else {
        Write-Info "No running containers found."
    }
    $ErrorActionPreference = $prevPref
}

function Update-ViaGit {
    if (Test-Path ".git") {
        Write-Info "Git repository detected. Updating via git..."

        $currentRemote = git remote get-url origin 2>$null
        if (-not $currentRemote) {
            git remote add origin $REPO_URL
        }

        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        git diff --quiet 2>$null
        $hasUnstaged = $LASTEXITCODE -ne 0
        git diff --cached --quiet 2>$null
        $hasStaged = $LASTEXITCODE -ne 0
        $ErrorActionPreference = $prevPref

        if ($hasUnstaged -or $hasStaged) {
            Write-Warn "Local changes detected. Stashing them..."
            $timestamp = Get-Date -Format "yyyyMMddHHmmss"
            git stash push -m "ars0n-update-$timestamp"
            Write-Info "Changes stashed. You can restore them later with 'git stash pop'."
        } else {
            Write-Info "No local changes detected."
        }

        git fetch origin --tags

        if ($script:LatestTag -eq "main") {
            git checkout main
            git pull --ff-only origin main
        } else {
            git checkout $script:LatestTag
        }
    } else {
        Write-Info "Not a git repository. Initializing git for updates..."

        git init
        git remote add origin $REPO_URL
        git fetch origin --tags

        if ($script:LatestTag -eq "main") {
            git checkout -f origin/main
            git checkout -B main
            git branch --set-upstream-to=origin/main main
        } else {
            git checkout -f $script:LatestTag
        }
    }

    Write-Info "Code updated to $script:LatestTag"
}

function Assert-Postgres18Guard {
    if (-not (Test-Path "docker-compose.yml")) {
        Write-Err "docker-compose.yml not found after update."
        exit 1
    }
    $composeText = Get-Content -Raw "docker-compose.yml"
    if ($composeText -notmatch "image:\s*postgres:18\.") {
        Write-Err "Safety check failed: docker-compose.yml does not pin PostgreSQL 18. Refusing to start against existing PG18 volume without an explicit dump/restore migration."
        exit 1
    }
    Write-Info "PostgreSQL 18 volume safety check passed."
}

function Rebuild-Containers {
    Write-Info "Rebuilding and starting containers sequentially via build.ps1..."
    if (-not (Test-Path ".\build.ps1")) {
        Write-Err "build.ps1 not found. Cannot run sequential build."
        exit 1
    }
    & ".\build.ps1"
    if ($LASTEXITCODE -ne 0) {
        Write-Err "Sequential build via build.ps1 failed (exit code $LASTEXITCODE)."
        exit 1
    }
    Write-Info "Containers rebuilt and started."
}

function Confirm-Update {
    Write-Info "Verifying update..."
    Start-Sleep -Seconds 10

    $running = docker ps --filter "name=ars0n-framework" --format "{{.Names}}"
    $count = ($running | Measure-Object).Count

    if ($count -gt 0) {
        Write-Info "$count containers running."
        Write-Info "Framework should be accessible at http://localhost"
    } else {
        Write-Warn "No containers appear to be running. Check logs with: docker compose logs"
    }
}

Write-Banner
Test-Prerequisites
Get-LatestVersion

Write-Host ""
Write-Info "This will update your Ars0n Framework to version: $LatestTag"
Write-Info "Your scan data and settings (stored in Docker volumes) will be preserved, and a SQL backup will be saved first."
Write-Host ""

$confirm = Read-Host "Continue with update? (y/N)"
if ($confirm -ne "y" -and $confirm -ne "Y") {
    Write-Info "Update cancelled."
    exit 0
}

Write-Host ""
Backup-StateAndDatabase
Stop-Containers
Update-ViaGit
Assert-Postgres18Guard
Rebuild-Containers
Confirm-Update

Write-Host ""
Write-Host "  +============================================+" -ForegroundColor Green
Write-Host "  |            Update Complete!                |" -ForegroundColor Green
Write-Host "  +============================================+" -ForegroundColor Green
Write-Host ""
Write-Info "Version: $LatestTag"
Write-Info "Access the framework at: http://localhost"
Write-Info "Backup saved in: $BackupDir"
Write-Host ""
