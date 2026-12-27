#!/bin/bash
# Moves this folder to the newest Ars0n Framework v2 release and keeps the data. It also upgrades a
# beta-0.1 install, whose own update script cannot build v2.
set -euo pipefail

REPO_URL="https://github.com/R-s0n/ars0n-framework-v2.git"
DB_CONTAINER="ars0n-framework-v2-db-1"
API_CONTAINER="ars0n-framework-v2-api-1"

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
        log_error "Docker does not answer. Start it, and check that your user may use it (docker info)."
        exit 1
    fi

    if ! docker compose version &> /dev/null; then
        log_error "Docker Compose v2 is missing. Install Docker Desktop, or the docker-compose-plugin package."
        exit 1
    fi

    if [ ! -f docker-compose.yml ]; then
        log_error "There is no docker-compose.yml here. Run this in the folder where you installed the framework."
        exit 1
    fi

    log_info "All prerequisites met."
}

# Reads version tags, one per line, and prints the highest one from 2.0 on. Anything else is skipped,
# which leaves out the old beta-0.1.x tags. The words sort in the right order by themselves:
# alpha, beta, rc, stable.
newest_tag() {
    awk '/^v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$/ {
        split(substr($0, 2), p, /[.-]/)
        if (p[1] >= 2) printf "%06d.%06d.%06d.%s.%06d %s\n", p[1], p[2], p[3], (p[4] == "" ? "stable" : p[4]), p[5], $0
    }' | LC_ALL=C sort | tail -n 1 | cut -d ' ' -f 2
}

# Is tag $1 newer than tag $2? An empty $2 is a beta-0.1 install, which has no VERSION file.
# The main branch carried the number 2.0.0-rc.1 before the first v2 release, and that version was never
# published, so any published one is newer.
is_newer() {
    local old="$2"
    if [ "$old" = "v2.0.0-rc.1" ]; then old=""; fi
    [ -n "$1" ] && [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$old" | newest_tag)" = "$1" ]
}

# GitHub's "latest release" skips betas, so ask git for the tags instead.
choose_version() {
    log_info "Looking for the newest version..."
    local tags
    if ! tags=$(git ls-remote --tags --refs "$REPO_URL"); then
        log_error "Could not reach GitHub to look for a new version. Nothing was changed."
        exit 1
    fi
    TARGET=$(printf '%s\n' "$tags" | sed 's#.*refs/tags/##' | newest_tag)
    CURRENT=""
    if [ -f VERSION ]; then
        CURRENT="v$(tr -d '[:space:]' < VERSION)"
    fi
    if ! is_newer "$TARGET" "$CURRENT"; then
        log_info "Already up to date (${CURRENT:-beta-0.1}). Newest published version: ${TARGET:-none yet}."
        exit 0
    fi
}

# Compose only knows the files it is given. Without this, updating a server or a ready-made images
# install would go on with docker-compose.yml alone, which is the local version built from source.
use_same_compose_files() {
    if [ -z "${COMPOSE_FILE:-}" ] && ! grep -qs '^COMPOSE_FILE=' .env; then
        local recorded file found=""
        recorded=$(docker inspect "$DB_CONTAINER" --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}' 2>/dev/null || true)
        while IFS= read -r file; do
            [ -n "$file" ] || continue
            [ -f "$file" ] || file="${file##*[\\/]}"
            if [ ! -f "$file" ]; then
                log_error "The framework was started with $file, which is not in this folder. Run this in the folder where you installed the framework."
                exit 1
            fi
            found="${found:+$found,}$file"
        done < <(printf '%s\n' "$recorded" | tr ',' '\n')
        # docker-compose.yml alone is what Compose reads by itself, together with your own override file.
        if [ -n "$found" ] && [ "${found##*[\\/]}" != docker-compose.yml ]; then
            export COMPOSE_FILE="$found" COMPOSE_PATH_SEPARATOR=","
        fi
    fi
    if ! docker compose config --quiet; then
        log_error "Docker Compose cannot read its files. See the message above. Nothing was changed."
        exit 1
    fi
    if grep -qs '^ARS0N_DOMAIN=' .env && ! docker compose config --services | grep -x caddy >/dev/null; then
        log_error "This looks like a server, but the server's compose file is not in use. Nothing was changed."
        log_error "Add the COMPOSE_FILE lines from the page 'Run it on a server' to .env and run this again."
        exit 1
    fi
    local pinned="${ARS0N_IMAGE_TAG:-$(sed -n 's/^ARS0N_IMAGE_TAG=//p' .env 2>/dev/null | tail -n 1 | tr -d "\"'\r")}"
    if [ -n "$pinned" ] && [ "$pinned" != "$TARGET" ] && [ "$pinned" != "latest" ]; then
        log_error "ARS0N_IMAGE_TAG holds the images at $pinned. Set it to $TARGET in .env, or remove it, and run this again."
        exit 1
    fi
}

# Get the new version and look at it before anything is stopped.
fetch_target() {
    if [ ! -e .git ]; then
        log_info "This folder is not a git clone. Setting up git to get the update..."
        git init --quiet
    fi
    git fetch --quiet "$REPO_URL" "refs/tags/$TARGET:refs/tags/$TARGET"
    if ! git cat-file -e "$TARGET:VERSION" 2>/dev/null; then
        log_error "$TARGET has no VERSION file, so it is not a v2 release. Nothing was changed."
        exit 1
    fi
    if ! git show "$TARGET:docker-compose.yml" | grep -E 'image:[[:space:]]*postgres:18\.' >/dev/null; then
        log_error "$TARGET does not use PostgreSQL 18, which this script expects. Nothing was changed."
        exit 1
    fi
}

db_is_running() {
    docker ps --filter "name=^/${DB_CONTAINER}$" --filter "status=running" --format "{{.Names}}" | grep -x "$DB_CONTAINER" >/dev/null
}

# Only this project's own volume. Other projects have a volume called postgres_data too.
resolve_postgres_volume() {
    # Sorted, so /data comes first: when both are mounted, that is where the older versions keep the files.
    PG_VOLUME=$(docker inspect "$DB_CONTAINER" --format '{{range .Mounts}}{{if eq .Type "volume"}}{{.Destination}} {{.Name}}{{"\n"}}{{end}}{{end}}' 2>/dev/null \
        | sed -n 's#^/var/lib/postgresql/data #1 #p; s#^/var/lib/postgresql #2 #p' | sort | sed -n '1s/^. //p' || true)
    if [ -z "$PG_VOLUME" ]; then
        PG_VOLUME="$(docker compose config | sed -n 's/^name: *//p' | head -n 1)_postgres_data"
        docker volume inspect "$PG_VOLUME" >/dev/null 2>&1 || PG_VOLUME=""
    fi
}

# Sets PG_MAJOR (empty when there is no database yet) and PG_DIR, the data folder inside the volume.
detect_postgres_version() {
    PG_MAJOR=""
    PG_DIR=""
    resolve_postgres_volume

    if db_is_running; then
        local num
        num=$(docker exec "$DB_CONTAINER" psql -U postgres -d ars0n -tAc "SHOW server_version_num;" 2>/dev/null | tr -d '[:space:]' || true)
        if [[ "$num" =~ ^[0-9]{6}$ ]]; then
            PG_MAJOR=$((10#$num / 10000))
            return
        fi
    fi

    if [ -n "$PG_VOLUME" ]; then
        local found
        if ! found=$(docker run --rm -v "${PG_VOLUME}:/pgvol:ro" alpine:3.21 sh -c '
            for d in /pgvol/18/docker /pgvol /pgvol/data /pgvol/*/docker; do
                if [ -s "$d/PG_VERSION" ]; then echo "$(cat "$d/PG_VERSION") $d"; break; fi
            done'); then
            log_error "Could not look at the database volume ${PG_VOLUME}. Nothing was changed."
            exit 1
        fi
        PG_MAJOR="${found%% *}"
        PG_DIR="${found#* }"
    fi
}

# Dumps the database in container $1 to file $2. The other arguments go to pg_dump.
dump_database() {
    local container="$1" dest="$2" tmp="/tmp/ars0n-update.dump" ok=0
    shift 2
    if docker exec "$container" pg_dump -U postgres -d ars0n "$@" -f "$tmp" && docker cp "$container:$tmp" "$dest"; then
        ok=1
    fi
    docker exec "$container" rm -f "$tmp" >/dev/null 2>&1 || true
    [ "$ok" -eq 1 ] && [ -s "$dest" ]
}

# The database is stopped, so read its files with a temporary server of the same major version.
dump_stopped_volume() {
    local dest="$1" name="ars0n-pg-dump-$$" ready=0 ok=0
    if [ -n "$(docker ps -q --filter "volume=${PG_VOLUME}")" ]; then
        log_error "Another container is using the volume ${PG_VOLUME}. Stop it and run this again."
        return 1
    fi
    log_info "Starting a temporary PostgreSQL ${PG_MAJOR} to read the old database..."
    docker run -d --name "$name" -e POSTGRES_PASSWORD=postgres -e "PGDATA=${PG_DIR}" \
        -v "${PG_VOLUME}:/pgvol" "postgres:${PG_MAJOR}" >/dev/null || return 1
    for _ in $(seq 1 60); do
        if docker exec "$name" pg_isready -U postgres >/dev/null 2>&1; then
            ready=1
            break
        fi
        sleep 1
    done
    if [ "$ready" -eq 1 ] && dump_database "$name" "$dest" --no-owner --no-privileges; then
        ok=1
    fi
    docker stop "$name" >/dev/null 2>&1 || true
    docker rm -f "$name" >/dev/null 2>&1 || true
    [ "$ok" -eq 1 ]
}

backup_state_and_database() {
    BACKUP_DIR=".ars0n-backup-$(date +%Y%m%d%H%M%S)"
    mkdir -p "$BACKUP_DIR"
    cp docker-compose.yml "$BACKUP_DIR/docker-compose.yml"
    if [ -d "wordlists" ]; then
        cp -r wordlists "$BACKUP_DIR/wordlists"
    fi

    MIGRATION_DUMP=""
    detect_postgres_version

    if [ -n "$PG_MAJOR" ] && [ "$PG_MAJOR" != 18 ]; then
        # PostgreSQL cannot open the files of another major version, older or newer. A dump in plain SQL
        # can go into any version.
        local dump="$BACKUP_DIR/ars0n-pg${PG_MAJOR}.sql"
        log_info "Your database uses PostgreSQL ${PG_MAJOR} and v2 uses PostgreSQL 18. It will be moved over for you."
        if db_is_running; then
            # Nothing may be written after the dump is taken.
            docker stop "$API_CONTAINER" >/dev/null 2>&1 || true
            if ! dump_database "$DB_CONTAINER" "$dump" --no-owner --no-privileges; then
                docker start "$API_CONTAINER" >/dev/null 2>&1 || true
                log_error "Could not back up the database, so the update stopped. Nothing was changed."
                exit 1
            fi
        elif ! dump_stopped_volume "$dump"; then
            log_error "Could not back up the database, so the update stopped. Nothing was changed."
            exit 1
        fi
        MIGRATION_DUMP="$dump"
    elif db_is_running; then
        log_info "Backing up the database to $BACKUP_DIR/ars0n-pre-update.dump..."
        if ! dump_database "$DB_CONTAINER" "$BACKUP_DIR/ars0n-pre-update.dump" -Fc; then
            log_error "Could not back up the database, so the update stopped. Nothing was changed."
            exit 1
        fi
    else
        log_warn "The database is not running, so there is no fresh backup of it. The update does not remove it."
    fi

    log_info "Backup saved to $BACKUP_DIR"
}

stop_containers() {
    log_info "Stopping the framework..."
    docker compose --profile '*' down || true
}

checkout_target() {
    if git rev-parse --quiet --verify HEAD >/dev/null; then
        if ! git diff --quiet || ! git diff --cached --quiet; then
            log_warn "You changed files of the framework. Putting your changes aside..."
            # Named here because git refuses to stash for someone who never told it a name.
            git -c user.name=ars0n-updater -c user.email=updater@localhost \
                stash push -m "ars0n-update-$(date +%Y%m%d%H%M%S)" || return 1
            log_info "Get them back later with 'git stash pop'."
        fi
        git checkout --quiet "$TARGET" || return 1
    else
        # A downloaded copy has no history to compare with, so its files are replaced. Your own
        # wordlists stay, and the backup has the old files.
        git checkout --quiet -f "$TARGET" || return 1
    fi
    log_info "Code updated to $TARGET"
}

# Runs before the api starts for the first time. It creates tables, and a dump cannot go in on top.
move_database_to_18() {
    [ -n "$MIGRATION_DUMP" ] || return 0
    local keep="old-postgres-${PG_MAJOR}"
    log_info "Moving the database to PostgreSQL 18..."
    if [ -n "$PG_VOLUME" ]; then
        docker run --rm -v "${PG_VOLUME}:/pgvol" alpine:3.21 sh -c '
            set -e
            mkdir "/pgvol/$1"
            find /pgvol -mindepth 1 -maxdepth 1 ! -name "old-postgres-*" -exec mv {} "/pgvol/$1/" \;
            chmod 755 /pgvol' _ "$keep"
    fi
    if docker compose up -d --wait db \
        && docker cp "$MIGRATION_DUMP" "$DB_CONTAINER:/tmp/restore.sql" \
        && docker exec "$DB_CONTAINER" psql -U postgres -d ars0n -v ON_ERROR_STOP=1 -q -1 -o /dev/null -f /tmp/restore.sql; then
        docker exec "$DB_CONTAINER" rm -f /tmp/restore.sql
        log_info "Database moved. The old files stay in the volume ${PG_VOLUME}, in the folder $keep."
        return 0
    fi
    log_error "The database could not be moved. Nothing is lost: the copy is in $MIGRATION_DUMP and the old"
    log_error "files are in the volume ${PG_VOLUME}, in the folder $keep. Do not start the framework yet."
    log_error "Report the message above: https://github.com/R-s0n/ars0n-framework-v2/issues"
    exit 1
}

install_and_start() {
    if docker compose config --images | grep '/ars0n-framework-v2-api:' >/dev/null; then
        log_info "Getting the ready-made images..."
        docker compose --profile '*' pull || return 1
        # Compose skips the scanners of a profile that is not active. Create them stopped, so that the
        # docker-broker can start each one when a scan needs it.
        if docker compose config --profiles | grep -x full >/dev/null; then
            docker compose --profile full up --no-start || return 1
        fi
        docker compose up -d
    else
        log_info "Building the images one after the other. This can take a while..."
        sh ./build.sh
    fi
}

verify_update() {
    log_info "Checking that the app runs..."
    sleep 10
    if [ -z "$(docker ps -q --filter "name=^/${API_CONTAINER}$")" ]; then
        log_error "The app does not run. Look at: docker logs ${API_CONTAINER}"
        exit 1
    fi
}

main() {
    print_banner
    check_prerequisites
    choose_version
    use_same_compose_files
    fetch_target

    echo ""
    log_info "This updates Ars0n Framework from ${CURRENT:-beta-0.1} to $TARGET."
    log_info "Your data stays, and the database is backed up first."
    echo ""
    read -r -p "Continue? (y/N): " CONFIRM
    if [[ ! "$CONFIRM" =~ ^[Yy]$ ]]; then
        log_info "Update cancelled."
        exit 0
    fi

    echo ""
    backup_state_and_database
    stop_containers
    if ! checkout_target; then
        log_error "Could not switch to $TARGET. See the message above. Start the version you had with: docker compose up -d"
        exit 1
    fi
    move_database_to_18
    if ! install_and_start; then
        log_error "The framework is stopped and the code is at $TARGET. Your data is safe."
        log_error "Fix the problem above, then run ./build.sh, or 'docker compose up -d' for ready-made images."
        exit 1
    fi
    verify_update

    echo ""
    echo -e "${GREEN}+==========================================+${NC}"
    echo -e "${GREEN}|         Update Complete!                 |${NC}"
    echo -e "${GREEN}+==========================================+${NC}"
    echo ""
    log_info "Version: $TARGET"
    log_info "Open http://localhost, or the port you set in ARS0N_HTTP_PORT."
    if [ -z "$CURRENT" ]; then
        log_info "New in v2: you sign in. Create your account at http://localhost/setup with the setup token from:"
        log_info "  docker logs ${API_CONTAINER} 2>&1 | grep -i bootstrap"
    fi
    log_info "Backup: $BACKUP_DIR"
    echo ""
}

# The tests load this file to call its functions. The update replaces this file while it runs, so
# everything sits in functions that bash has read by now, and the exit is on the same line.
if [ "${BASH_SOURCE[0]:-$0}" = "$0" ]; then
    cd "$(dirname "$0")"
    main "$@"; exit
fi
