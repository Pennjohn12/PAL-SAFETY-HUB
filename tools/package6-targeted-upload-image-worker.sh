#!/usr/bin/env bash
# Executed only by one future approved Cloud Build worker. No publication.
set -euo pipefail
umask 077
ulimit -f 4096
IMAGE='__PAL_IMAGE__'
CID=''; PRIMARY=NOT_STARTED; CLOSURE=NO_CONTAINER; OWNED=false
finish() {
  local rc=$? running
  trap - EXIT INT TERM
  if [[ "$OWNED" == true ]]; then
    CLOSURE=STOP_UNCONFIRMED
    timeout -k 5s 25s docker stop --time 10 "$CID" >/dev/null 2>&1 || rc=1
    running=$(timeout -k 5s 15s docker inspect --format '{{.State.Running}}' "$CID") || running=unknown
    if [[ "$running" == false ]]; then CLOSURE=OWNED_CONTAINER_STOPPED; else rc=1; fi
  fi
  printf 'PAL_R08_WORKER PRIMARY=%s CLOSURE=%s\n' "$PRIMARY" "$CLOSURE"
  [[ "$PRIMARY" == QUALIFIED && "$CLOSURE" == OWNED_CONTAINER_STOPPED ]] || rc=1
  exit "$rc"
}
trap finish EXIT
trap 'PRIMARY=INTERRUPTED; exit 1' INT TERM
[[ ! -e /workspace/pal-r08 ]] && mkdir -m 700 /workspace/pal-r08
printf '%s' '__PAL_PROBE_BASE64__' | base64 -d > /workspace/pal-r08/probe.cjs
EXPECTED='__PAL_EXPECTED_BASE64__'
PRIMARY=IMAGE_PULL
# One invocation. Docker's layer/auth transport is managed inside this bounded
# build step. No claim that Docker performs a single HTTP request is made.
timeout -k 5s 240s docker pull "$IMAGE" > /workspace/pal-r08/pull.txt 2>&1
PRIMARY=IMAGE_METADATA
timeout -k 5s 15s docker image inspect "$IMAGE" > /workspace/pal-r08/image.json
# Native Docker template checks avoid executing anything from image metadata.
[[ $(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$IMAGE") == linux/amd64 ]]
[[ $(docker image inspect --format '{{.Config.User}}' "$IMAGE") == 33:33 ]]
[[ $(docker image inspect --format '{{.Config.WorkingDir}}' "$IMAGE") == /workspace ]]
[[ $(docker image inspect --format '{{json .Config.Entrypoint}}' "$IMAGE") == '["/cnb/process/web"]' ]]
[[ $(docker image inspect --format '{{len .Config.Cmd}}' "$IMAGE") == 0 ]]
[[ $(docker image inspect --format '{{len .Config.Volumes}}' "$IMAGE") == 0 ]]
PRIMARY=CONTAINER_CREATE_UNCONFIRMED
CID=$(timeout -k 5s 30s docker create --name pal-align-r08-upload --label pal.execution=align-r08 \
  --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 512m --memory-swap 512m --cpus 1 --pids-limit 128 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=67108864 --restart no \
  --log-driver json-file --log-opt max-size=1m --log-opt max-file=1 \
  --env PORT=8080 --env GCLOUD_PROJECT=pal-safety-hub-staging \
  --env 'FIREBASE_CONFIG={"projectId":"pal-safety-hub-staging","storageBucket":"pal-safety-hub-staging.firebasestorage.app"}' \
  --env PAL_P6_UPLOAD_ACTIVATION_MODE=disabled --env PAL_SENSITIVE_VAULT_RETENTION_MODE=disabled \
  --env PAL_INITIAL_SCAN_RETRY_MODE=disabled "$IMAGE")
[[ "$CID" =~ ^[a-f0-9]{64}$ ]]
[[ $(docker inspect --format '{{.Id}} {{.Name}} {{index .Config.Labels "pal.execution"}}' "$CID") == "$CID /pal-align-r08-upload align-r08" ]]
[[ $(docker inspect --format '{{.Config.Image}}' "$CID") == "$IMAGE" ]]
OWNED=true; CLOSURE=OWNED_CONTAINER_NOT_STOPPED
[[ $(docker inspect --format '{{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{len .HostConfig.Binds}} {{len .HostConfig.PortBindings}}' "$CID") == 'none true 0 0' ]]
PRIMARY=APP_START
timeout -k 5s 15s docker start "$CID" >/dev/null
# One startup, no restart. A fixed grace period avoids repeating HTTP probes.
sleep 20
[[ $(docker inspect --format '{{.State.Running}}' "$CID") == true ]]
PRIMARY=FILES_AND_DISABLED_HTTP
timeout -k 5s 25s docker exec -i --env "PAL_IMAGE_EXPECTED=$EXPECTED" "$CID" /layers/google.nodejs.runtime/node/bin/node - < /workspace/pal-r08/probe.cjs
PRIMARY=QUALIFIED
