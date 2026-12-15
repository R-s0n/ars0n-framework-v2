#!/usr/bin/env sh
# Reliable first-time build for the Ars0n Framework.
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
# Building ONE service at a time removes both: nothing competes for resources, and no two image
# exports collide. It is slower than a parallel build, but it finishes, which is the point.
# NOTE: there is no Docker/Compose setting that bounds the parallel build here -- COMPOSE_PARALLEL_LIMIT
# throttles container create/start/pull, NOT the build phase (verified on Compose v2.40 / Docker 29).
# Serial, one `docker compose build <svc>` per service, is the only mechanism that actually works.
#
# Shared base images under docker/_bases/ are built FIRST so all downstream Python, Chromium, Alpine,
# and Debian tool containers reuse one deduplicated base layer (saving gigabytes of disk space and
# avoiding redundant apt-get/apk upgrades). Cached images are instant, so re-running this after a
# partial build only compiles what is missing. Each image gets up to 3 attempts; the final attempt
# rebuilds that single image with --no-cache without pruning the host's global Docker build cache.
#
# Usage:  ./build.sh
set -eu

compose() { docker compose "$@"; }

build_base() {
  tag="$1"
  ctx="$2"
  attempt=1
  max=3
  while true; do
    if [ "$attempt" -ge "$max" ]; then
      printf '>>> [%s] build attempt %d (rebuilding --no-cache)\n' "$tag" "$attempt"
      if docker build --no-cache -t "$tag" "$ctx"; then
        break
      fi
      echo "!!! [$tag] failed after $attempt attempts. See the error above." >&2
      exit 1
    fi
    printf '>>> [%s] build attempt %d\n' "$tag" "$attempt"
    if docker build -t "$tag" "$ctx"; then
      break
    fi
    attempt=$((attempt + 1))
    sleep 8
  done
}

echo ">>> Building 5 shared internal base images sequentially..."
build_base "ars0n-base-alpine:v2" "docker/_bases/alpine"
build_base "ars0n-base-debian:v2" "docker/_bases/debian"
build_base "ars0n-base-chromium:v2" "docker/_bases/chromium"
build_base "ars0n-base-node-chromium:v2" "docker/_bases/node-chromium"
build_base "ars0n-base-python311:v2" "docker/_bases/python311"

echo ">>> Building service images sequentially (avoids parallel-build races; cached layers are instant)..."
for svc in $(compose config --services); do
  attempt=1
  max=3
  while true; do
    if [ "$attempt" -ge "$max" ]; then
      # Final attempt: rebuild this single service with --no-cache without wiping the host's
      # global Docker build cache (which affects unrelated projects).
      printf '>>> [%s] build attempt %d (rebuilding --no-cache)\n' "$svc" "$attempt"
      if compose build --no-cache "$svc"; then
        break
      fi
      echo "!!! [$svc] failed after $attempt attempts (including --no-cache). See the error above." >&2
      echo "!!! If it mentions 'parent snapshot does not exist', the containerd image store is wedged:" >&2
      echo "!!! restart Docker Desktop, then re-run ./build.sh (built images are cached)." >&2
      exit 1
    fi
    printf '>>> [%s] build attempt %d\n' "$svc" "$attempt"
    if compose build "$svc"; then
      break
    fi
    attempt=$((attempt + 1))
    sleep 8
  done
done

echo ">>> Pre-pulling pinned multi-arch OWASP Amass image..."
if ! docker pull "caffix/amass:v4.2.0@sha256:b11100806a4fd31990103a92d296cd5b7dd5442502e3cf51aceeeaa397305d08"; then
  echo "!!! Warning: could not pre-pull caffix/amass:v4.2.0 (will pull on first Amass scan)." >&2
fi

if [ -z "${DOCKER_SOCK_GID:-}" ] && [ -S /var/run/docker.sock ]; then
  sock_gid="$(stat -c '%g' /var/run/docker.sock 2>/dev/null || stat -f '%g' /var/run/docker.sock 2>/dev/null || true)"
  if [ -n "$sock_gid" ]; then
    export DOCKER_SOCK_GID="$sock_gid"
    echo ">>> Detected /var/run/docker.sock GID=${DOCKER_SOCK_GID} for non-root docker-broker"
  fi
fi

echo ">>> All images built. Starting the stack..."
compose up -d
echo ">>> Done. Check status with: docker compose ps"
