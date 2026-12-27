# Moves this folder to the newest Ars0n Framework v2 release and keeps the data. It also upgrades a
# beta-0.1 install, whose own update script cannot build v2.

# Docker and git write progress and warnings to stderr, which Windows PowerShell 5.1 turns into errors
# that stop the script. Every step checks the exit code instead.
$ErrorActionPreference = "Continue"

$REPO_URL = "https://github.com/R-s0n/ars0n-framework-v2.git"
$DB_CONTAINER = "ars0n-framework-v2-db-1"
$API_CONTAINER = "ars0n-framework-v2-api-1"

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

    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        Write-Err "Docker is not installed. Please install Docker Desktop first."
        exit 1
    }

    if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
        Write-Err "Git is not installed. Please install Git first."
        exit 1
    }

    docker info --format "{{.ServerVersion}}" 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Err "Docker does not answer. Start Docker Desktop and wait until it is ready."
        exit 1
    }

    docker compose version 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Err "Docker Compose v2 is missing. Update Docker Desktop."
        exit 1
    }

    if (-not (Test-Path "docker-compose.yml")) {
        Write-Err "There is no docker-compose.yml here. Run this in the folder where you installed the framework."
        exit 1
    }

    Write-Info "All prerequisites met."
}

# Returns the highest version tag from 2.0 on. Anything else is skipped, which leaves out the old
# beta-0.1.x tags. The words sort in the right order by themselves: alpha, beta, rc, stable.
function Get-NewestTag {
    param([string[]]$Tags)
    $keyed = foreach ($tag in $Tags) {
        if ($tag -cmatch '^v(\d+)\.(\d+)\.(\d+)(?:-(alpha|beta|rc)\.(\d+))?$' -and [int]$Matches[1] -ge 2) {
            $word = if ($Matches[4]) { $Matches[4] } else { "stable" }
            [pscustomobject]@{
                Tag = $tag
                Key = "{0:d6}.{1:d6}.{2:d6}.{3}.{4:d6}" -f [int]$Matches[1], [int]$Matches[2], [int]$Matches[3], $word, [int]$Matches[5]
            }
        }
    }
    ($keyed | Sort-Object Key | Select-Object -Last 1).Tag
}

# Is $New newer than $Old? An empty $Old is a beta-0.1 install, which has no VERSION file.
# The main branch carried the number 2.0.0-rc.1 before the first v2 release, and that version was never
# published, so any published one is newer.
function Test-Newer {
    param([string]$New, [string]$Old)
    if ($New -ceq $Old) { return $false }
    if ($Old -ceq "v2.0.0-rc.1") { $Old = "" }
    return [bool]($New -and ($New -cne $Old) -and ((Get-NewestTag @($New, $Old)) -ceq $New))
}

# GitHub's "latest release" skips betas, so ask git for the tags instead.
function Select-Version {
    Write-Info "Looking for the newest version..."
    $refs = git ls-remote --tags --refs $REPO_URL
    if ($LASTEXITCODE -ne 0) {
        Write-Err "Could not reach GitHub to look for a new version. Nothing was changed."
        exit 1
    }
    $script:Target = Get-NewestTag @($refs | ForEach-Object { $_ -replace '^.*refs/tags/', '' })
    $script:Current = ""
    if (Test-Path "VERSION") {
        $script:Current = "v" + (Get-Content -Raw "VERSION").Trim()
    }
    if (-not (Test-Newer $script:Target $script:Current)) {
        $have = if ($script:Current) { $script:Current } else { "beta-0.1" }
        $published = if ($script:Target) { $script:Target } else { "none yet" }
        Write-Info "Already up to date ($have). Newest published version: $published."
        exit 0
    }
}

# Compose only knows the files it is given. Without this, updating a server or a ready-made images
# install would go on with docker-compose.yml alone, which is the local version built from source.
function Set-ComposeFiles {
    $dotenv = @(if (Test-Path ".env") { Get-Content ".env" })
    if (-not $env:COMPOSE_FILE -and -not ($dotenv -match '^COMPOSE_FILE=')) {
        # json, because PowerShell 5.1 and 7 pass quotes inside an argument differently.
        $labels = docker inspect $DB_CONTAINER --format '{{json .Config.Labels}}' 2>$null | ConvertFrom-Json
        $recorded = if ($labels) { $labels.'com.docker.compose.project.config_files' } else { "" }
        $found = @()
        foreach ($file in @("$recorded".Split(",") | Where-Object { $_.Trim() })) {
            $file = $file.Trim()
            if (-not (Test-Path -LiteralPath $file)) { $file = $file -replace '^.*[\\/]', '' }
            if (-not (Test-Path -LiteralPath $file)) {
                Write-Err "The framework was started with $file, which is not in this folder. Run this in the folder where you installed the framework."
                exit 1
            }
            $found += $file
        }
        # docker-compose.yml alone is what Compose reads by itself, together with your own override file.
        if ($found -and ($found -join ",") -notmatch '^([^,]*[\\/])?docker-compose\.yml$') {
            $env:COMPOSE_FILE = $found -join ","
            $env:COMPOSE_PATH_SEPARATOR = ","
        }
    }
    docker compose config --quiet
    if ($LASTEXITCODE -ne 0) {
        Write-Err "Docker Compose cannot read its files. See the message above. Nothing was changed."
        exit 1
    }
    if (($dotenv -match '^ARS0N_DOMAIN=') -and -not ((docker compose config --services) -contains "caddy")) {
        Write-Err "This looks like a server, but the server's compose file is not in use. Nothing was changed."
        Write-Err "Add the COMPOSE_FILE lines from the page 'Run it on a server' to .env and run this again."
        exit 1
    }
    $pinned = $env:ARS0N_IMAGE_TAG
    if (-not $pinned) {
        $line = $dotenv -match '^ARS0N_IMAGE_TAG=' | Select-Object -Last 1
        if ($line) { $pinned = ($line -replace '^ARS0N_IMAGE_TAG=', '').Trim().Trim('"', "'") }
    }
    if ($pinned -and $pinned -ne $script:Target -and $pinned -ne "latest") {
        Write-Err "ARS0N_IMAGE_TAG holds the images at $pinned. Set it to $($script:Target) in .env, or remove it, and run this again."
        exit 1
    }
}

# Get the new version and look at it before anything is stopped.
function Get-Target {
    if (-not (Test-Path ".git")) {
        Write-Info "This folder is not a git clone. Setting up git to get the update..."
        git init --quiet
    }
    git fetch --quiet $REPO_URL "refs/tags/$($script:Target):refs/tags/$($script:Target)"
    if ($LASTEXITCODE -ne 0) {
        Write-Err "Could not download $($script:Target). Nothing was changed."
        exit 1
    }
    git cat-file -e "$($script:Target):VERSION" 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Err "$($script:Target) has no VERSION file, so it is not a v2 release. Nothing was changed."
        exit 1
    }
    if (-not ((git show "$($script:Target):docker-compose.yml") -match 'image:\s*postgres:18\.')) {
        Write-Err "$($script:Target) does not use PostgreSQL 18, which this script expects. Nothing was changed."
        exit 1
    }
}

function Test-DbRunning {
    return [bool](docker ps --filter "name=^/$DB_CONTAINER$" --filter "status=running" --format "{{.Names}}" 2>$null)
}

# Only this project's own volume. Other projects have a volume called postgres_data too.
function Resolve-PostgresVolume {
    $script:PgVolume = ""
    $mounts = docker inspect $DB_CONTAINER --format '{{json .Mounts}}' 2>$null | ConvertFrom-Json
    # Sorted, so /data comes first: when both are mounted, that is where the older versions keep the files.
    foreach ($mount in @($mounts | Sort-Object Destination -Descending)) {
        if ($mount.Type -eq "volume" -and $mount.Destination -match '^/var/lib/postgresql(/data)?$') {
            $script:PgVolume = $mount.Name
            break
        }
    }
    if (-not $script:PgVolume) {
        $name = (docker compose config) -match '^name: ' | Select-Object -First 1
        $volume = ("$name" -replace '^name:\s*', '').Trim() + "_postgres_data"
        docker volume inspect $volume 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $script:PgVolume = $volume }
    }
}

# Sets PgMajor (0 when there is no database yet) and PgDir, the data folder inside the volume.
function Find-PostgresVersion {
    $script:PgMajor = 0
    $script:PgDir = ""
    Resolve-PostgresVolume

    if (Test-DbRunning) {
        $num = docker exec $DB_CONTAINER psql -U postgres -d ars0n -tAc "SHOW server_version_num;" 2>$null
        if ("$num".Trim() -match '^\d{6}$') {
            # Not [int](x / 10000), which rounds 189999 up to 19.
            $script:PgMajor = [int]"$num".Trim().Substring(0, 2)
            return
        }
    }

    if ($script:PgVolume) {
        $probe = 'for d in /pgvol/18/docker /pgvol /pgvol/data /pgvol/*/docker; do if [ -s $d/PG_VERSION ]; then echo $(cat $d/PG_VERSION) $d; break; fi; done'
        $found = docker run --rm -v "$($script:PgVolume):/pgvol:ro" alpine:3.21 sh -c $probe
        if ($LASTEXITCODE -ne 0) {
            Write-Err "Could not look at the database volume $($script:PgVolume). Nothing was changed."
            exit 1
        }
        if ("$found".Trim() -match '^(\d+) (\S+)$') {
            $script:PgMajor = [int]$Matches[1]
            $script:PgDir = $Matches[2]
        }
    }
}

# Dumps the database in a container to a file. It is written inside the container and copied out,
# because Windows PowerShell 5.1 would change the bytes on the way through a pipe.
function Export-Database {
    param([string]$Container, [string]$DestPath, [string[]]$DumpArgs)
    $tmp = "/tmp/ars0n-update.dump"
    $ok = $false
    docker exec $Container pg_dump -U postgres -d ars0n @DumpArgs -f $tmp | Out-Null
    if ($LASTEXITCODE -eq 0) {
        docker cp "${Container}:$tmp" $DestPath | Out-Null
        $ok = ($LASTEXITCODE -eq 0)
    }
    docker exec $Container rm -f $tmp 2>$null | Out-Null
    return ($ok -and (Test-Path $DestPath) -and (Get-Item $DestPath).Length -gt 0)
}

# The database is stopped, so read its files with a temporary server of the same major version.
function Export-StoppedVolume {
    param([string]$DestPath)
    if (docker ps -q --filter "volume=$($script:PgVolume)") {
        Write-Err "Another container is using the volume $($script:PgVolume). Stop it and run this again."
        return $false
    }
    $name = "ars0n-pg-dump-$PID"
    Write-Info "Starting a temporary PostgreSQL $($script:PgMajor) to read the old database..."
    docker run -d --name $name -e POSTGRES_PASSWORD=postgres -e "PGDATA=$($script:PgDir)" -v "$($script:PgVolume):/pgvol" "postgres:$($script:PgMajor)" | Out-Null
    if ($LASTEXITCODE -ne 0) { return $false }
    $ok = $false
    for ($i = 0; $i -lt 60; $i++) {
        docker exec $name pg_isready -U postgres 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $ok = Export-Database $name $DestPath @("--no-owner", "--no-privileges")
            break
        }
        Start-Sleep -Seconds 1
    }
    docker stop $name 2>$null | Out-Null
    docker rm -f $name 2>$null | Out-Null
    return $ok
}

function Backup-StateAndDatabase {
    $script:BackupDir = ".ars0n-backup-$(Get-Date -Format 'yyyyMMddHHmmss')"
    New-Item -ItemType Directory -Path $script:BackupDir -Force | Out-Null
    Copy-Item "docker-compose.yml" "$script:BackupDir\docker-compose.yml"
    if (Test-Path "wordlists") {
        Copy-Item -Recurse "wordlists" "$script:BackupDir\wordlists"
    }

    $script:MigrationDump = ""
    Find-PostgresVersion

    if ($script:PgMajor -ne 0 -and $script:PgMajor -ne 18) {
        # PostgreSQL cannot open the files of another major version, older or newer. A dump in plain SQL
        # can go into any version.
        $dump = Join-Path $script:BackupDir "ars0n-pg$($script:PgMajor).sql"
        Write-Info "Your database uses PostgreSQL $($script:PgMajor) and v2 uses PostgreSQL 18. It will be moved over for you."
        if (Test-DbRunning) {
            # Nothing may be written after the dump is taken.
            docker stop $API_CONTAINER 2>$null | Out-Null
            $dumped = Export-Database $DB_CONTAINER $dump @("--no-owner", "--no-privileges")
            if (-not $dumped) { docker start $API_CONTAINER 2>$null | Out-Null }
        } else {
            $dumped = Export-StoppedVolume $dump
        }
        if (-not $dumped) {
            Write-Err "Could not back up the database, so the update stopped. Nothing was changed."
            exit 1
        }
        $script:MigrationDump = $dump
    } elseif (Test-DbRunning) {
        $dump = Join-Path $script:BackupDir "ars0n-pre-update.dump"
        Write-Info "Backing up the database to $dump..."
        if (-not (Export-Database $DB_CONTAINER $dump @("-Fc"))) {
            Write-Err "Could not back up the database, so the update stopped. Nothing was changed."
            exit 1
        }
    } else {
        Write-Warn "The database is not running, so there is no fresh backup of it. The update does not remove it."
    }

    Write-Info "Backup saved to $script:BackupDir"
}

function Stop-Containers {
    Write-Info "Stopping the framework..."
    docker compose --profile '*' down
}

function Switch-ToTarget {
    git rev-parse --quiet --verify HEAD 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
        git diff --quiet 2>$null
        $changed = $LASTEXITCODE -ne 0
        git diff --cached --quiet 2>$null
        if ($changed -or $LASTEXITCODE -ne 0) {
            Write-Warn "You changed files of the framework. Putting your changes aside..."
            # Named here because git refuses to stash for someone who never told it a name.
            git -c user.name=ars0n-updater -c user.email=updater@localhost stash push -m "ars0n-update-$(Get-Date -Format 'yyyyMMddHHmmss')" | Out-Host
            if ($LASTEXITCODE -ne 0) { return $false }
            Write-Info "Get them back later with 'git stash pop'."
        }
        git checkout --quiet $script:Target
    } else {
        # A downloaded copy has no history to compare with, so its files are replaced. Your own
        # wordlists stay, and the backup has the old files.
        git checkout --quiet -f $script:Target
    }
    if ($LASTEXITCODE -ne 0) { return $false }
    Write-Info "Code updated to $($script:Target)"
    return $true
}

# Runs before the api starts for the first time. It creates tables, and a dump cannot go in on top.
function Move-DatabaseTo18 {
    if (-not $script:MigrationDump) { return }
    $keep = "old-postgres-$($script:PgMajor)"
    Write-Info "Moving the database to PostgreSQL 18..."
    $ok = $true
    if ($script:PgVolume) {
        $move = "set -e; mkdir /pgvol/$keep; find /pgvol -mindepth 1 -maxdepth 1 ! -name 'old-postgres-*' -exec mv {} /pgvol/$keep/ ';'; chmod 755 /pgvol"
        docker run --rm -v "$($script:PgVolume):/pgvol" alpine:3.21 sh -c $move
        $ok = ($LASTEXITCODE -eq 0)
    }
    if ($ok) { docker compose up -d --wait db; $ok = ($LASTEXITCODE -eq 0) }
    if ($ok) { docker cp $script:MigrationDump "${DB_CONTAINER}:/tmp/restore.sql"; $ok = ($LASTEXITCODE -eq 0) }
    if ($ok) { docker exec $DB_CONTAINER psql -U postgres -d ars0n -v ON_ERROR_STOP=1 -q -1 -o /dev/null -f /tmp/restore.sql; $ok = ($LASTEXITCODE -eq 0) }
    if (-not $ok) {
        Write-Err "The database could not be moved. Nothing is lost: the copy is in $($script:MigrationDump) and the old"
        Write-Err "files are in the volume $($script:PgVolume), in the folder $keep. Do not start the framework yet."
        Write-Err "Report the message above: https://github.com/R-s0n/ars0n-framework-v2/issues"
        exit 1
    }
    docker exec $DB_CONTAINER rm -f /tmp/restore.sql
    Write-Info "Database moved. The old files stay in the volume $($script:PgVolume), in the folder $keep."
}

function Install-AndStart {
    # Out-Host, so that what docker prints does not become part of the returned value.
    if ((docker compose config --images) -match '/ars0n-framework-v2-api:') {
        Write-Info "Getting the ready-made images..."
        docker compose --profile '*' pull | Out-Host
        if ($LASTEXITCODE -ne 0) { return $false }
        # Compose skips the scanners of a profile that is not active. Create them stopped, so that the
        # docker-broker can start each one when a scan needs it.
        if ((docker compose config --profiles) -contains "full") {
            docker compose --profile full up --no-start | Out-Host
            if ($LASTEXITCODE -ne 0) { return $false }
        }
        docker compose up -d | Out-Host
    } else {
        Write-Info "Building the images one after the other. This can take a while..."
        & ".\build.ps1" | Out-Host
    }
    return ($LASTEXITCODE -eq 0)
}

function Confirm-Update {
    Write-Info "Checking that the app runs..."
    Start-Sleep -Seconds 10
    if (-not (docker ps -q --filter "name=^/$API_CONTAINER$")) {
        Write-Err "The app does not run. Look at: docker logs $API_CONTAINER"
        exit 1
    }
}

function Invoke-Update {
    Write-Banner
    Test-Prerequisites
    Select-Version
    Set-ComposeFiles
    Get-Target

    $from = if ($script:Current) { $script:Current } else { "beta-0.1" }
    Write-Host ""
    Write-Info "This updates Ars0n Framework from $from to $($script:Target)."
    Write-Info "Your data stays, and the database is backed up first."
    Write-Host ""

    $confirm = Read-Host "Continue? (y/N)"
    if ($confirm -ne "y") {
        Write-Info "Update cancelled."
        exit 0
    }

    Write-Host ""
    Backup-StateAndDatabase
    Stop-Containers
    if (-not (Switch-ToTarget)) {
        Write-Err "Could not switch to $($script:Target). See the message above. Start the version you had with: docker compose up -d"
        exit 1
    }
    Move-DatabaseTo18
    if (-not (Install-AndStart)) {
        Write-Err "The framework is stopped and the code is at $($script:Target). Your data is safe."
        Write-Err "Fix the problem above, then run build.ps1, or 'docker compose up -d' for ready-made images."
        exit 1
    }
    Confirm-Update

    Write-Host ""
    Write-Host "  +============================================+" -ForegroundColor Green
    Write-Host "  |            Update Complete!                |" -ForegroundColor Green
    Write-Host "  +============================================+" -ForegroundColor Green
    Write-Host ""
    Write-Info "Version: $($script:Target)"
    Write-Info "Open http://localhost, or the port you set in ARS0N_HTTP_PORT."
    if (-not $script:Current) {
        Write-Info "New in v2: you sign in. Create your account at http://localhost/setup with the setup token from:"
        Write-Info "  docker logs $API_CONTAINER 2>&1 | Select-String bootstrap"
    }
    Write-Info "Backup: $script:BackupDir"
    Write-Host ""
}

# The tests load this file to call its functions.
if ($MyInvocation.InvocationName -ne '.') {
    Set-Location $PSScriptRoot
    Invoke-Update
}
