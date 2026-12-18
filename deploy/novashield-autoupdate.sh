#!/bin/sh
# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Keeps a Docker installation of NovaShield up to date by itself.
#
# Follows the image CI publishes for the default branch (ghcr.io/crypto90/novashield:latest) - CI pushes it only
# after the whole test suite passed, with a signed build attestation. When a new image appears:
#   1. backup of the data volume (the container is stopped for it, about half a minute)
#   2. the running image is kept as novashield:rollback
#   3. the new image is started with your compose file (the checkout's compose file is fast-forwarded too)
#   4. health check; if the new version does not become healthy, the previous image is started again (and, if that
#      does not come up either, the data backup restored) and this image is never tried again
# NovaShield itself reports every update and every rollback as a notification ("NovaShield updates").
#
# Run it every 15 minutes as a user that may use Docker, e.g. with cron:
#   */15 * * * * /opt/novashield/deploy/novashield-autoupdate.sh >> $HOME/novashield-autoupdate.log 2>&1
# or with the systemd timer next to this file. `novashield-autoupdate.sh --check` only tells whether an update is due.
#
# Settings (environment variables, defaults in brackets):
#   NOVASHIELD_UPDATE_IMAGE   image to follow                     [ghcr.io/crypto90/novashield:latest]
#   NOVASHIELD_CONTAINER      container name                      [novashield]
#   NOVASHIELD_LOCAL_TAG      image name your compose file runs   [novashield:latest]
#   NOVASHIELD_COMPOSE_DIR    folder with the compose file        [/opt/novashield]
#   NOVASHIELD_COMPOSE_FILE   compose file                        [docker-compose.home.yml]
#   NOVASHIELD_DATA_VOLUME    data volume                         [novashield_novashield-data]
#   NOVASHIELD_BACKUP_DIR     where backups go                    [$HOME]
#   NOVASHIELD_BACKUP_KEEP    automatic backups kept              [5]
#   NOVASHIELD_UPDATE_STATE   state folder                        [$HOME/.novashield-autoupdate]
#   NOVASHIELD_HEALTH_WAIT    seconds to wait for "healthy"       [180]
set -u
IMAGE=${NOVASHIELD_UPDATE_IMAGE:-ghcr.io/crypto90/novashield:latest}
CONTAINER=${NOVASHIELD_CONTAINER:-novashield}
LOCAL_TAG=${NOVASHIELD_LOCAL_TAG:-novashield:latest}
ROLLBACK_TAG=${LOCAL_TAG%%:*}:rollback
COMPOSE_DIR=${NOVASHIELD_COMPOSE_DIR:-/opt/novashield}
COMPOSE_FILE=${NOVASHIELD_COMPOSE_FILE:-docker-compose.home.yml}
VOLUME=${NOVASHIELD_DATA_VOLUME:-novashield_novashield-data}
BACKUP_DIR=${NOVASHIELD_BACKUP_DIR:-$HOME}
KEEP=${NOVASHIELD_BACKUP_KEEP:-5}
STATE=${NOVASHIELD_UPDATE_STATE:-$HOME/.novashield-autoupdate}
WAIT=${NOVASHIELD_HEALTH_WAIT:-180}

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*"; }
die() { log "ERROR: $*"; exit 1; }

mkdir -p "$STATE" && chmod 700 "$STATE" || die "cannot create $STATE"
# one run at a time (cron may start the next one while a slow pull is still running)
if ! mkdir "$STATE/lock" 2>/dev/null; then
  if [ -n "$(find "$STATE/lock" -maxdepth 0 -mmin +60 2>/dev/null)" ]; then rmdir "$STATE/lock" && mkdir "$STATE/lock" || exit 0
  else log "another update is running"; exit 0; fi
fi
trap 'rmdir "$STATE/lock" 2>/dev/null' EXIT INT TERM

command -v docker >/dev/null 2>&1 || die "docker not found"
docker pull -q "$IMAGE" >/dev/null 2>&1 || die "pull of $IMAGE failed (network or registry) - next try later"
NEW=$(docker image inspect -f '{{.Id}}' "$IMAGE" 2>/dev/null) || die "pulled image not found"
CUR=$(docker inspect -f '{{.Image}}' "$CONTAINER" 2>/dev/null) || die "container $CONTAINER not found"
rev() { docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$1" 2>/dev/null | cut -c1-40; }

if [ "$NEW" = "$CUR" ]; then
  [ "${1:-}" = "--check" ] && log "up to date ($(rev "$IMAGE" | cut -c1-7))"
  exit 0
fi
if [ -f "$STATE/bad-image" ] && [ "$(cat "$STATE/bad-image")" = "$NEW" ]; then
  [ "${1:-}" = "--check" ] && log "$NEW failed before and is skipped - waiting for the next image"
  exit 0
fi
NEW_REV=$(rev "$IMAGE"); CUR_REV=$(rev "$CUR")
if [ "${1:-}" = "--check" ]; then log "update due: ${CUR_REV:-$CUR} -> ${NEW_REV:-$NEW}"; exit 0; fi
log "update: ${CUR_REV:-${CUR#sha256:}} -> ${NEW_REV:-${NEW#sha256:}}"

# status for NovaShield itself (read once at its next start and reported as a notification)
status() {  # result detail
  printf '{"result": "%s", "from": "%s", "to": "%s", "from_image": "%s", "to_image": "%s", "at": "%s", "detail": "%s", "reported": false}\n' \
    "$1" "$CUR_REV" "$NEW_REV" "$CUR" "$NEW" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(printf '%s' "$2" | tr -d '"\\' | tr '\n\t\r' '   ' | cut -c1-400)" |
    docker run --rm -i --user 0 --entrypoint sh -v "$VOLUME":/data "$ROLLBACK_TAG" \
      -c 'cat > /data/autoupdate-status.json && chown novashield /data/autoupdate-status.json 2>/dev/null; chmod 600 /data/autoupdate-status.json' \
    || log "could not write the status file (NovaShield will not report this run)"
}
up() { (cd "$COMPOSE_DIR" && docker compose -f "$COMPOSE_FILE" up -d --no-build 2>&1 | tail -2); }
healthy() {
  i=0
  while [ $i -lt "$WAIT" ]; do
    h=$(docker inspect -f '{{.State.Health.Status}} {{.RestartCount}}' "$CONTAINER" 2>/dev/null)
    case "$h" in "healthy 0") return 0 ;; unhealthy*) return 1 ;; esac
    case "$h" in *" 0") ;; *) [ -n "$h" ] && return 1 ;; esac  # it restarted: crashed on start
    sleep 5; i=$((i + 5))
  done
  return 1
}

# space for the backup: twice the last one, at least 1 GB
last=$(ls -t "$BACKUP_DIR"/novashield-data-*.tar.gz 2>/dev/null | head -1)
size=0; [ -n "$last" ] && size=$(du -k "$last" | cut -f1)
need=$(( size * 2 / 1024 + 1024 ))
free=$(df -Pm "$BACKUP_DIR" | awk 'NR==2 {print $4}')
[ "${free:-0}" -ge "$need" ] || die "only ${free} MB free in $BACKUP_DIR, need ${need} MB for the backup - not updating"

docker image tag "$CUR" "$ROLLBACK_TAG" || die "cannot tag the running image"
if [ -d "$COMPOSE_DIR/.git" ]; then  # the compose file may change with an update
  (cd "$COMPOSE_DIR" && git fetch -q origin 2>/dev/null && git merge --ff-only -q "origin/$(git rev-parse --abbrev-ref HEAD)" 2>/dev/null) \
    || log "note: could not fast-forward $COMPOSE_DIR (local changes?) - its compose file stays as it is"
fi

BK="$BACKUP_DIR/novashield-data-auto-$(date +%Y-%m-%d-%H%M).tar.gz"
docker stop -t 30 "$CONTAINER" >/dev/null || die "cannot stop $CONTAINER"
if ! docker run --rm --user 0 --entrypoint tar -v "$VOLUME":/data:ro -v "$BACKUP_DIR":/backup "$ROLLBACK_TAG" \
       czf "/backup/$(basename "$BK")" -C /data . || ! gzip -t "$BK" 2>/dev/null; then
  rm -f "$BK"; docker start "$CONTAINER" >/dev/null; die "backup failed - not updating, NovaShield runs on as before"
fi
docker run --rm --user 0 --entrypoint sh -v "$BACKUP_DIR":/backup "$ROLLBACK_TAG" \
  -c "chown $(id -u):$(id -g) '/backup/$(basename "$BK")' && chmod 600 '/backup/$(basename "$BK")'"
log "backup: $BK"
ls -t "$BACKUP_DIR"/novashield-data-auto-*.tar.gz 2>/dev/null | tail -n +$((KEEP + 1)) | while read -r old; do rm -f "$old"; done

status updated ""
docker image tag "$IMAGE" "$LOCAL_TAG"
up
if healthy; then
  rm -f "$STATE/bad-image"
  log "updated to ${NEW_REV:-$NEW} - healthy"
  exit 0
fi

# ---- the new version did not come up: back to the previous one
why=$(docker logs --tail 15 "$CONTAINER" 2>&1 | tr -d '"\\' | tail -5)
echo "$NEW" > "$STATE/bad-image"
log "new version not healthy - rolling back. Last log lines: $why"
docker image tag "$ROLLBACK_TAG" "$LOCAL_TAG"
status rolled_back "the new version did not become healthy within ${WAIT}s: $why"
up
if healthy; then log "rolled back to ${CUR_REV:-$CUR} - healthy"; exit 1; fi
log "the previous version is not healthy either - restoring the data backup $BK"
docker stop -t 30 "$CONTAINER" >/dev/null
docker run --rm --user 0 --entrypoint sh -v "$VOLUME":/data -v "$BACKUP_DIR":/backup "$ROLLBACK_TAG" \
  -c "find /data -mindepth 1 -delete && tar xzf '/backup/$(basename "$BK")' -C /data" || die "restore failed - restore $BK by hand"
status rolled_back "the new version did not become healthy; data restored from $(basename "$BK"): $why"
up
healthy && { log "rolled back with restored data - healthy"; exit 1; }
die "NovaShield is not healthy after the rollback - check: docker logs $CONTAINER"
