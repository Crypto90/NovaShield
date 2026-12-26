#!/bin/sh
# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Keeps a Docker installation of NovaShield up to date by itself.
#
# Follows the image CI publishes for the default branch (ghcr.io/crypto90/novashield:latest) - CI pushes it only
# after the whole test suite passed, with a signed build attestation. When a new image appears:
#   1. the attestation is checked: an image that the release workflow of the default branch did not build, or one older
#      than the running one, is not installed
#   2. the checkout's compose file is fast-forwarded, and docker compose has to be able to use it
#   3. backup of the data volume (the container is stopped for it, about half a minute)
#   4. the running image is kept as novashield:rollback and the new one started the way NovaShield was started before:
#      folder, compose files, env files, project and volume are read from the running container
#   5. health check; if the new version does not become healthy, the previous image is started again (and, if that
#      does not come up either, the data backup restored) and this image is never tried again
# NovaShield itself reports every update, every rollback and what keeps it from being updated as a notification
# ("NovaShield updates"). Whatever goes wrong here, NovaShield is started again. If this script is ended while it waits for the new
# version (reboot, power failure), the next run looks after it and goes back to the previous image if it is not healthy.
#
# Run it every 15 minutes as a user that may use Docker, e.g. with cron:
#   */15 * * * * /opt/novashield/deploy/novashield-autoupdate.sh >> $HOME/novashield-autoupdate.log 2>&1
# or with the systemd timer next to this file. `novashield-autoupdate.sh --check` only tells whether an update is due.
# A stack made in Portainer is updated in Portainer.
#
# Settings (environment variables, defaults in brackets):
#   NOVASHIELD_UPDATE_IMAGE   image to follow                     [ghcr.io/crypto90/novashield:latest]
#   NOVASHIELD_UPDATE_REPO    GitHub repository whose workflow docker.yml has to have built it; empty: not checked
#                                                                 [Crypto90/NovaShield, for another image empty]
#   NOVASHIELD_CONTAINER      container name                      [novashield]
#   NOVASHIELD_LOCAL_TAG      image name your compose file runs   [novashield:latest]
#   NOVASHIELD_COMPOSE_DIR    folder with the compose file        [as the container was started]
#   NOVASHIELD_COMPOSE_FILE   compose file, several with commas   [as the container was started]
#   NOVASHIELD_BACKUP_DIR     where backups go                    [$HOME]
#   NOVASHIELD_BACKUP_KEEP    automatic backups kept              [5]
#   NOVASHIELD_UPDATE_STATE   state folder                        [$HOME/.novashield-autoupdate]
#   NOVASHIELD_HEALTH_WAIT    seconds to wait for "healthy"       [180]
set -u
IMAGE=${NOVASHIELD_UPDATE_IMAGE:-ghcr.io/crypto90/novashield:latest}
case "$IMAGE" in
  ghcr.io/crypto90/novashield|ghcr.io/crypto90/novashield:*) REPO=${NOVASHIELD_UPDATE_REPO-Crypto90/NovaShield} ;;
  *) REPO=${NOVASHIELD_UPDATE_REPO:-} ;;
esac
CONTAINER=${NOVASHIELD_CONTAINER:-novashield}
LOCAL_TAG=${NOVASHIELD_LOCAL_TAG:-novashield:latest}
ROLLBACK_TAG=${LOCAL_TAG%%:*}:rollback
BACKUP_DIR=${NOVASHIELD_BACKUP_DIR:-$HOME}
KEEP=${NOVASHIELD_BACKUP_KEEP:-5}
STATE=${NOVASHIELD_UPDATE_STATE:-$HOME/.novashield-autoupdate}
WAIT=${NOVASHIELD_HEALTH_WAIT:-180}
# checks the attestation (https://github.com/sigstore/cosign), the same image as gcr.io/projectsigstore/cosign:v3.1.7
COSIGN=ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*"; }
die() { log "ERROR: $*"; exit 1; }

mkdir -p "$STATE" && chmod 700 "$STATE" || die "cannot create $STATE"
for tool in docker flock; do command -v $tool >/dev/null 2>&1 || die "$tool not found"; done
# one run at a time (cron may start the next one while a slow pull is still running)
exec 9> "$STATE/running" || die "cannot write to $STATE"
flock -n 9 || { log "another update is running"; exit 0; }

# The file "stopped" exists while NovaShield is down for an update. Whatever ends this script, it is started again - after a
# power failure by the next run.
start_again() { [ ! -f "$STATE/stopped" ] || { docker start "$CONTAINER" >/dev/null 2>&1 && rm -f "$STATE/stopped"; }; }
trap start_again EXIT
trap 'exit 1' HUP INT TERM
start_again

of() { docker inspect -f "$1" "$CONTAINER" 2>/dev/null; }
about() { docker image inspect -f "{{index .Config.Labels \"org.opencontainers.image.$2\"}}" "$1" 2>/dev/null | cut -c1-40; }
label() { of "{{index .Config.Labels \"com.docker.compose.$1\"}}"; }
files() { label "$1" | tr ',' '\n' | while read -r f; do echo "${f#"$FOLDER"/}"; done | paste -s -d , -; }
compose() { (cd "$COMPOSE_DIR" && set -f && IFS=, && COMPOSE_PROJECT_NAME=$PROJECT COMPOSE_FILE=$COMPOSE_FILE COMPOSE_PATH_SEPARATOR=, docker compose $ENV_FILES "$@"); }

# the shell and tar of the installed image on the data volume: no network, nothing else of this machine, only the rights this takes
in_data() {  # ro|rw command
  docker run --rm -i --network none --read-only --user 0 --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
    --security-opt no-new-privileges:true --entrypoint sh -v "$VOLUME:/data:$1" "$CUR" -c "$2"
}
# status for NovaShield itself (reported as a notification at its next start or within the hour)
status() {  # result detail
  printf '{"result": "%s", "from": "%s", "to": "%s", "from_image": "%s", "to_image": "%s", "at": "%s", "detail": "%s", "reported": false}\n' \
    "$1" "$CUR_REV" "$NEW_REV" "$CUR" "$NEW" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(printf '%s' "$2" | tr -d '"\\' | tr '\n\t\r' '   ' | cut -c1-400)" |
    in_data rw 'cat > /data/autoupdate-status.json && chown novashield /data/autoupdate-status.json 2>/dev/null; chmod 600 /data/autoupdate-status.json' \
    || { log "could not write the status file (NovaShield will not report this run)"; return 1; }
}
checkout_back() { [ -z "$before" ] || git -C "$COMPOSE_DIR" reset -q --keep "$before" 2>/dev/null; }
# Not updated, and NovaShield runs on. What the next run still finds is told, once until an update works again.
refuse() {  # reason text
  checkout_back
  case "$(cat "$STATE/refused" 2>/dev/null)" in
    "$1 told") ;;
    "$1") status refused "$2" && echo "$1 told" > "$STATE/refused" ;;
    *) echo "$1" > "$STATE/refused" ;;
  esac
  die "$2 - not updating"
}
why=""
up() { why=$(compose up -d --no-build 2>&1) || { why=$(echo "$why" | tail -2); return 1; }; }
healthy() {
  i=0; n=$(of '{{.RestartCount}}')
  while [ $i -lt "$WAIT" ]; do
    case "$(of '{{.State.Running}} {{.State.Health.Status}} {{.RestartCount}}')" in
      "true healthy ${n:-0}") return 0 ;;
      "true starting ${n:-0}"|"") ;;
      *) break ;;  # unhealthy, stopped or restarted: crashed on start
    esac
    sleep 5; i=$((i + 5))
  done
  why=$(docker logs --tail 15 "$CONTAINER" 2>&1 | tail -5)
  return 1
}

# back to the previous version; returns if it does not become healthy
back() {
  echo "$NEW" > "$STATE/bad-image"
  log "new version not healthy - rolling back: $why"
  problem="the new version did not become healthy: $why"
  docker image tag "$CUR" "$LOCAL_TAG"; checkout_back
  status rolled_back "$problem"
  up || return 1
  rm -f "$STATE/switch"
  ! healthy || { rm -f "$STATE/stopped"; log "rolled back to ${CUR_REV:-$CUR} - healthy"; exit 1; }
}
failed() { die "NovaShield is not healthy after the rollback: $why - check: docker logs $CONTAINER"; }

# The file "switch" exists from the start of the new version until it is known whether it works, and holds what it takes to go
# back. A run that finds it follows one that was ended in between.
KEPT="CUR NEW CUR_REV NEW_REV VOLUME PROJECT COMPOSE_DIR COMPOSE_FILE ENV_FILES before"
if [ -s "$STATE/switch" ]; then
  if [ "${1:-}" = "--check" ]; then log "the last update was cut off - the next run looks after it"; exit 0; fi
  log "the last update was cut off"
  for v in $KEPT; do IFS= read -r "$v"; done < "$STATE/switch"
  # docker compose may have been replacing the container: the new one then still has the name it is made with
  left=$(docker ps -aq --filter "name=^[0-9a-f]{12}_$CONTAINER\$" 2>/dev/null) || die "docker does not answer"
  for c in $left; do docker rename "$c" "$CONTAINER" 2>/dev/null || docker rm "$c" >/dev/null; done
  start_again
  # (without the data backup: this may be long after it was made)
  healthy || { back; log "the data is as the new version left it, the backup from before is in $BACKUP_DIR"; failed; }
  rm -f "$STATE/switch"
fi

docker pull -q "$IMAGE" >/dev/null 2>&1 || die "pull of $IMAGE failed (network or registry) - next try later"
NEW=$(docker image inspect -f '{{.Id}}' "$IMAGE" 2>/dev/null) || die "pulled image not found"
CUR=$(of '{{.Image}}') || die "container $CONTAINER not found"
# a compose file that runs the published name itself: until the new image is checked the name stays with the running one
[ "${IMAGE%:latest}" != "${LOCAL_TAG%:latest}" ] || docker image tag "$CUR" "$LOCAL_TAG"
NEW_REV=$(about "$NEW" revision); CUR_REV=$(about "$CUR" revision)

if [ "$NEW" = "$CUR" ]; then
  rm -f "$STATE/refused"
  [ "${1:-}" = "--check" ] && log "up to date ($(echo "$NEW_REV" | cut -c1-7))"
  exit 0
fi
if [ -f "$STATE/bad-image" ] && [ "$(cat "$STATE/bad-image")" = "$NEW" ]; then
  [ "${1:-}" = "--check" ] && log "$NEW failed before and is skipped - waiting for the next image"
  exit 0
fi
if [ "${1:-}" = "--check" ]; then log "update due: ${CUR_REV:-$CUR} -> ${NEW_REV:-$NEW}"; exit 0; fi
log "update: ${CUR_REV:-${CUR#sha256:}} -> ${NEW_REV:-${NEW#sha256:}}"

# ---- how NovaShield was started
VOLUME=$(of '{{range .Mounts}}{{if eq .Destination "/data"}}{{if .Name}}{{.Name}}{{else}}{{.Source}}{{end}}{{end}}{{end}}')
PROJECT=$(label project)
before=""  # the commit of the checkout, once it was fast-forwarded
FOLDER=$(label project.working_dir)
COMPOSE_DIR=${NOVASHIELD_COMPOSE_DIR:-$FOLDER}
COMPOSE_FILE=${NOVASHIELD_COMPOSE_FILE:-$(files project.config_files)}
ENV_FILES=$(files project.environment_file | sed 's/[^,][^,]*/--env-file,&/g')  # only where it was started with --env-file

# ---- everything that can be checked while NovaShield runs
[ -n "$PROJECT" ] && [ -n "$COMPOSE_FILE" ] || refuse compose "the container $CONTAINER was not started with docker compose"
[ -n "$VOLUME" ] || refuse volume "the container $CONTAINER has no volume at /data"

# GitHub names the workflow and the default branch, cosign checks what is signed: this very image, built by that workflow there
attested() {
  signer=$(docker run --rm --cap-drop ALL --entrypoint python "$CUR" -c 'import json, sys, urllib.request
repo = json.load(urllib.request.urlopen("https://api.github.com/repos/" + sys.argv[1], timeout=30))
print("https://github.com/%(full_name)s/.github/workflows/docker.yml@refs/heads/%(default_branch)s" % repo)' "$REPO" 2> "$STATE/error") || return 1
  digest=$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$NEW" | grep "^${IMAGE%:*}@" | head -1)
  docker run --rm --cap-drop ALL "$COSIGN" verify-attestation --type slsaprovenance1 --certificate-identity "$signer" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$digest" > /dev/null 2> "$STATE/error"
}
if [ -z "$REPO" ]; then log "note: nobody checks who built $IMAGE (NOVASHIELD_UPDATE_REPO)"
else attested || refuse signature "the build attestation of the new image could not be confirmed ($(tail -1 "$STATE/error" | cut -c1-250))"; fi
new=$(about "$NEW" created); cur=$(about "$CUR" created)
[ -z "$new" ] || [ -z "$cur" ] || ! expr "$new" \< "$cur" >/dev/null || refuse older "the published image is older than the running one"

# space for the backup: twice the last one, at least 1 GB
last=$(ls -t "$BACKUP_DIR"/novashield-data-*.tar.gz 2>/dev/null | head -1)
size=0; [ -n "$last" ] && size=$(du -k "$last" | cut -f1)
need=$(( size * 2 / 1024 + 1024 ))
free=$(df -Pm "$BACKUP_DIR" | awk 'NR==2 {print $4}')
[ "${free:-0}" -ge "$need" ] || refuse space "only ${free:-0} MB free in $BACKUP_DIR, need ${need} MB for the backup"

if [ -d "$COMPOSE_DIR/.git" ]; then  # the compose file may change with an update
  before=$(git -C "$COMPOSE_DIR" rev-parse HEAD 2>/dev/null)
  (cd "$COMPOSE_DIR" && git fetch -q origin 2>/dev/null && git merge --ff-only -q "origin/$(git rev-parse --abbrev-ref HEAD)" 2>/dev/null) \
    || { before=""; log "note: could not fast-forward $COMPOSE_DIR (local changes?) - its compose file stays as it is"; }
fi
images=$(compose config --images 2>&1) || refuse compose "docker compose cannot use $COMPOSE_FILE in $COMPOSE_DIR: $(echo "$images" | tail -1)"
echo "$images" | sed 's/:latest$//' | grep -qxF "${LOCAL_TAG%:latest}" || refuse compose "$COMPOSE_FILE does not run $LOCAL_TAG (NOVASHIELD_LOCAL_TAG)"
docker image tag "$CUR" "$ROLLBACK_TAG" || die "cannot tag the running image"
BK="$BACKUP_DIR/novashield-data-auto-$(date +%Y-%m-%d-%H%M).tar.gz"
(umask 077 && : > "$BK") 2>/dev/null || refuse backup "cannot write to $BACKUP_DIR"

# ---- backup and switch
: > "$STATE/stopped"
docker stop -t 30 "$CONTAINER" >/dev/null || { rm -f "$BK"; checkout_back; die "cannot stop $CONTAINER"; }
if ! in_data ro 'tar czf - -C /data .' < /dev/null > "$BK" || ! gzip -t "$BK" 2>/dev/null || ! tar tzf "$BK" | grep -q '^\./.'; then
  rm -f "$BK"; checkout_back; echo "$NEW" > "$STATE/bad-image"  # not every 15 minutes: the next image is tried again
  status refused "the backup of the data volume failed - this image is skipped, the next published one is tried"
  die "backup failed - not updating, NovaShield runs on as before"
fi
log "backup: $BK"
ls -t "$BACKUP_DIR"/novashield-data-auto-*.tar.gz 2>/dev/null | tail -n +$((KEEP + 1)) | while read -r old; do rm -f "$old"; done

for v in $KEPT; do eval "printf '%s\n' \"\$$v\""; done > "$STATE/switch"
sync "$STATE/switch"  # there after a power failure, too
status updated ""
if docker image tag "$NEW" "$LOCAL_TAG" && up && healthy; then
  rm -f "$STATE/bad-image" "$STATE/refused" "$STATE/stopped" "$STATE/switch"
  log "updated to ${NEW_REV:-$NEW} - healthy"
  exit 0
fi
back || failed
log "the previous version is not healthy either - restoring the data backup $BK"
docker stop -t 30 "$CONTAINER" >/dev/null && in_data rw 'rm -rf /data/.restore && mkdir /data/.restore && tar xzf - -C /data/.restore &&
  find /data -mindepth 1 -maxdepth 1 ! -name .restore -exec rm -rf {} + &&
  find /data/.restore -mindepth 1 -maxdepth 1 -exec mv -t /data {} + && rmdir /data/.restore' < "$BK" || die "restore failed - restore $BK by hand"
status rolled_back "data restored from $(basename "$BK"): $problem"
up && healthy && { rm -f "$STATE/stopped"; log "rolled back with restored data - healthy"; exit 1; }
failed
