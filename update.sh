#!/bin/bash
set -euo pipefail

REPO_URL="https://github.com/R-s0n/ars0n-framework-v2.git"
LATEST_RELEASE_URL="https://github.com/R-s0n/ars0n-framework-v2/releases/latest"
API_URL="https://api.github.com/repos/R-s0n/ars0n-framework-v2/releases/latest"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

print_banner() {
    echo -e "${CYAN}"
    echo "  +==========================================+"
    echo "  |     Ars0n Framework v2 - Updater         |"
    echo "  +==========================================+"
    echo -e "${NC}"
}

log_info()    { echo -e "${GREEN}[INFO]${NC} $1"; }
log_warn()    { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error()   { echo -e "${RED}[ERROR]${NC} $1"; }

check_prerequisites() {
    log_info "Checking prerequisites..."

    if ! command -v docker &> /dev/null; then
        log_error "Docker is not installed. Please install Docker first."
        exit 1
    fi

    if ! command -v git &> /dev/null; then
        log_error "Git is not installed. Please install Git first."
        exit 1
    fi

    if ! docker info &> /dev/null; then
        log_error "Docker daemon is not running. Please start Docker."
        exit 1
    fi

    log_info "All prerequisites met."
}

get_latest_version() {
    log_info "Checking latest release tag..."
    LATEST_TAG=""

    # Prefer the GitHub /releases/latest redirect so unauthenticated API rate limits do not fail updates.
    if command -v curl &> /dev/null; then
        LOCATION=$(curl -fsSI -A "ars0n-framework-v2-updater" "$LATEST_RELEASE_URL" 2>/dev/null | grep -i '^location:' | tail -1 | tr -d '\r' | awk '{print $2}' || true)
        if [[ "$LOCATION" =~ /releases/tag/([^/?#]+)$ ]]; then
            LATEST_TAG="${BASH_REMATCH[1]}"
            log_info "Latest release (redirect): $LATEST_TAG"
            return
        fi

        LATEST_TAG=$(curl -fsSL -A "ars0n-framework-v2-updater" "$API_URL" 2>/dev/null | grep '"tag_name"' | head -1 | sed 's/.*"tag_name": *"\([^"]*\)".*/\1/' || true)
        if [ -n "$LATEST_TAG" ]; then
            log_info "Latest release (API): $LATEST_TAG"
            return
        fi
    fi

    log_warn "Could not determine a published release tag. Falling back to main branch."
    LATEST_TAG="main"
}

backup_state_and_database() {
    BACKUP_DIR=".ars0n-backup-$(date +%Y%m%d%H%M%S)"
    mkdir -p "$BACKUP_DIR"

    if [ -f "docker-compose.yml" ]; then
        cp docker-compose.yml "$BACKUP_DIR/docker-compose.yml"
    fi

    if [ -d "wordlists" ]; then
        cp -r wordlists "$BACKUP_DIR/wordlists"
    fi

    # Take a logical PostgreSQL backup BEFORE stopping containers so scan data can always be restored.
    if docker ps --filter "name=^/ars0n-framework-v2-db-1$" --filter "status=running" --format "{{.Names}}" | grep -q '^ars0n-framework-v2-db-1$'; then
        DUMP_PATH="$BACKUP_DIR/ars0n-pre-update.sql"
        log_info "Backing up PostgreSQL database to $DUMP_PATH..."
        if ! docker exec ars0n-framework-v2-db-1 pg_dump -U postgres -d ars0n > "$DUMP_PATH"; then
            log_error "Database pg_dump failed. Aborting update before stopping containers."
            exit 1
        fi
        log_info "Database backup completed."
    else
        log_warn "Database container is not running; skipping pre-update pg_dump."
    fi

    log_info "Backup saved to $BACKUP_DIR"
}

stop_containers() {
    log_info "Stopping running containers..."
    if docker compose ps --quiet 2>/dev/null | grep -q .; then
        docker compose down || true
        log_info "Containers stopped."
    else
        log_info "No running containers found."
    fi
}

update_via_git() {
    if [ -d ".git" ]; then
        log_info "Git repository detected. Updating via git..."

        CURRENT_REMOTE=$(git remote get-url origin 2>/dev/null || echo "")
        if [ -z "$CURRENT_REMOTE" ]; then
            git remote add origin "$REPO_URL"
        fi

        if git diff --quiet && git diff --cached --quiet; then
            log_info "No local changes detected."
        else
            log_warn "Local changes detected. Stashing them..."
            git stash push -m "ars0n-update-$(date +%Y%m%d%H%M%S)"
            log_info "Changes stashed. You can restore them later with 'git stash pop'."
        fi

        git fetch origin --tags

        if [ "$LATEST_TAG" = "main" ]; then
            git checkout main
            git pull --ff-only origin main
        else
            git checkout "$LATEST_TAG"
        fi
    else
        log_info "Not a git repository. Initializing git for updates..."

        git init
        git remote add origin "$REPO_URL"
        git fetch origin --tags

        if [ "$LATEST_TAG" = "main" ]; then
            git checkout -f origin/main
            git checkout -B main
            git branch --set-upstream-to=origin/main main
        else
            git checkout -f "$LATEST_TAG"
        fi
    fi

    log_info "Code updated to $LATEST_TAG"
}

assert_postgres18_guard() {
    if [ ! -f "docker-compose.yml" ]; then
        log_error "docker-compose.yml not found after update."
        exit 1
    fi
    if ! grep -Eq 'image:[[:space:]]*postgres:18\.' docker-compose.yml; then
        log_error "Safety check failed: docker-compose.yml does not pin PostgreSQL 18. Refusing to start against existing PG18 volume without an explicit dump/restore migration."
        exit 1
    fi
    log_info "PostgreSQL 18 volume safety check passed."
}

rebuild_containers() {
    log_info "Rebuilding and starting containers sequentially via ./build.sh..."
    if [ ! -f "./build.sh" ]; then
        log_error "./build.sh not found. Cannot run sequential build."
        exit 1
    fi
    sh ./build.sh
    log_info "Containers rebuilt and started."
}

verify_update() {
    log_info "Verifying update..."
    sleep 10

    RUNNING=$(docker ps --filter "name=ars0n-framework" --format "{{.Names}}" | wc -l)
    if [ "$RUNNING" -gt 0 ]; then
        log_info "$RUNNING containers running."
        log_info "Framework should be accessible at http://localhost"
    else
        log_warn "No containers appear to be running. Check logs with: docker compose logs"
    fi
}

print_banner
check_prerequisites
get_latest_version

echo ""
log_info "This will update your Ars0n Framework to version: $LATEST_TAG"
log_info "Your scan data and settings (stored in Docker volumes) will be preserved, and a SQL backup will be saved first."
echo ""
read -r -p "Continue with update? (y/N): " CONFIRM
if [[ ! "$CONFIRM" =~ ^[Yy]$ ]]; then
    log_info "Update cancelled."
    exit 0
fi

echo ""
backup_state_and_database
stop_containers
update_via_git
assert_postgres18_guard
rebuild_containers
verify_update

echo ""
echo -e "${GREEN}+==========================================+${NC}"
echo -e "${GREEN}|         Update Complete!                 |${NC}"
echo -e "${GREEN}+==========================================+${NC}"
echo ""
log_info "Version: $LATEST_TAG"
log_info "Access the framework at: http://localhost"
log_info "Backup saved in: $BACKUP_DIR"
echo ""
