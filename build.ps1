# Reliable first-time build for the Ars0n Framework (Windows / PowerShell).
#
# WHY THIS EXISTS. `docker compose up -d --build` builds every image in PARALLEL. On a cold cache
# that means ~17 source tools compiling at once, which fails two ways that have nothing to do with
# the code:
#   * CPU/network contention starves a heavy compile (x8's Rust build) until BuildKit's deadline
#     fires: "failed to solve: Internal: context deadline exceeded".
#   * Docker's containerd image store (the default since Docker Desktop 29) races when several
#     builds export/tag at the same time: 'image "...": already exists', or
#     'failed to prepare extraction snapshot ... parent snapshot does not exist' (which also leaves
#     the build cache corrupted).
# Building ONE service at a time removes both. There is no Docker/Compose setting that bounds the
# parallel build here -- COMPOSE_PARALLEL_LIMIT throttles container create/start/pull, NOT the build
# phase (verified on Compose v2.40 / Docker 29); serial builds are the only mechanism that works.
#
# Shared base images under docker/_bases/ are built FIRST so all downstream Python, Chromium, Alpine,
# and Debian tool containers reuse one deduplicated base layer (saving gigabytes of disk space and
# avoiding redundant apt-get/apk upgrades). Cached images are instant, so re-running this after a
# partial build only compiles what is missing. Each image gets up to 3 attempts; the final attempt
# rebuilds that single image with --no-cache without pruning your host's global Docker build cache.
#
# Usage:  .\build.ps1
#
# Note: $ErrorActionPreference is deliberately NOT 'Stop' because `docker build` / `docker compose
# build` writes progress to stderr, which PowerShell 5.1 would otherwise treat as a terminating
# error. Success is judged by $LASTEXITCODE instead.

$ErrorActionPreference = 'Continue'

# Without these checks the base images build for minutes before the first compose command fails.
docker compose version *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "!!! Docker Compose v2 is missing. Install or update Docker Desktop."
    exit 1
}
docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "!!! Docker does not answer. Start Docker Desktop and wait until it is ready."
    exit 1
}
# Every profile, so a low-memory install gets the images of its stopped scanners too.
$services = docker compose --profile '*' config --services
if ($LASTEXITCODE -ne 0) {
    Write-Host "Could not read services from docker-compose.yml. Run this from the folder that contains it."
    exit 1
}

$bases = @(
    @{ Tag = "ars0n-base-alpine:v2";        Context = "docker/_bases/alpine" },
    @{ Tag = "ars0n-base-debian:v2";        Context = "docker/_bases/debian" },
    @{ Tag = "ars0n-base-chromium:v2";      Context = "docker/_bases/chromium" },
    @{ Tag = "ars0n-base-node-chromium:v2"; Context = "docker/_bases/node-chromium" },
    @{ Tag = "ars0n-base-python311:v2";     Context = "docker/_bases/python311" }
)

Write-Host ">>> Building 5 shared internal base images sequentially..."
foreach ($b in $bases) {
    $attempt = 1
    $max = 3
    while ($true) {
        if ($attempt -ge $max) {
            Write-Host (">>> [{0}] build attempt {1} (rebuilding --no-cache)" -f $b.Tag, $attempt)
            docker build --no-cache -t $b.Tag $b.Context
            if ($LASTEXITCODE -eq 0) { break }
            Write-Host ("!!! [{0}] failed after {1} attempts. See the error above." -f $b.Tag, $attempt)
            exit 1
        }
        Write-Host (">>> [{0}] build attempt {1}" -f $b.Tag, $attempt)
        docker build -t $b.Tag $b.Context
        if ($LASTEXITCODE -eq 0) { break }
        $attempt++
        Start-Sleep -Seconds 8
    }
}

Write-Host ">>> Building service images sequentially (avoids parallel-build races; cached layers are instant)..."
foreach ($svc in $services) {
    $attempt = 1
    $max = 3
    while ($true) {
        if ($attempt -ge $max) {
            # Final attempt: rebuild this single service with --no-cache without wiping the host's
            # global Docker build cache (which affects unrelated projects).
            Write-Host (">>> [{0}] build attempt {1} (rebuilding --no-cache)" -f $svc, $attempt)
            docker compose build --no-cache $svc
            if ($LASTEXITCODE -eq 0) { break }
            Write-Host ("!!! [{0}] failed after {1} attempts (including --no-cache). See the error above." -f $svc, $attempt)
            Write-Host "!!! If it mentions 'parent snapshot does not exist', the containerd image store is wedged:"
            Write-Host "!!! restart Docker Desktop, then re-run .\build.ps1 (built images are cached)."
            exit 1
        }
        Write-Host (">>> [{0}] build attempt {1}" -f $svc, $attempt)
        docker compose build $svc
        if ($LASTEXITCODE -eq 0) { break }
        $attempt++
        Start-Sleep -Seconds 8
    }
}

Write-Host ">>> Pre-pulling pinned multi-arch OWASP Amass image..."
docker pull "caffix/amass:v4.2.0@sha256:b11100806a4fd31990103a92d296cd5b7dd5442502e3cf51aceeeaa397305d08"
if ($LASTEXITCODE -ne 0) {
    Write-Host "!!! Warning: could not pre-pull caffix/amass:v4.2.0 (will pull on first Amass scan)."
}

Write-Host ">>> All images built. Starting the stack..."
# Compose skips the scanners of a profile that is not active. Create them stopped, so that the
# docker-broker can start each one when a scan needs it.
if ((docker compose config --profiles) -contains 'full') {
    docker compose --profile full up --no-start
    if ($LASTEXITCODE -ne 0) { Write-Host "!!! Could not create the scanner containers; see output above."; exit 1 }
}
docker compose up -d
if ($LASTEXITCODE -ne 0) {
    Write-Host "!!! The images are built, but the stack did not start. See the error above."
    Write-Host "!!! For 'port is already allocated', put a free port in .env, for example ARS0N_HTTP_PORT=8080,"
    Write-Host "!!! and run: docker compose up -d"
    exit 1
}
Write-Host ">>> Done. Check status with: docker compose ps"
