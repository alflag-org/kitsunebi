#!/bin/sh
set -eu

if [ "${KITSUNEBI_REAL_GAMEAP:-}" != 1 ]; then
  echo "real GameAP contract checks skipped (set KITSUNEBI_REAL_GAMEAP=1)"
  exit 0
fi
: "${GAMEAP_BASE_URL:?GAMEAP_BASE_URL is required}"
: "${GAMEAP_PAT:?GAMEAP_PAT is required by the secret resolver}"
: "${GAMEAP_ADMIN_TOKEN:?GAMEAP_ADMIN_TOKEN is required for the node daemon probe}"
: "${GAMEAP_TEST_SERVER_ID:?GAMEAP_TEST_SERVER_ID is required}"
: "${GAMEAP_TEST_NODE_ID:?GAMEAP_TEST_NODE_ID is required}"
: "${GAMEAP_LIFECYCLE_CONSENT:?set GAMEAP_LIFECYCLE_CONSENT=I_UNDERSTAND_DISPOSABLE_LIFECYCLE}"
: "${GAMEAP_DISPOSABLE_SERVER_ID:?GAMEAP_DISPOSABLE_SERVER_ID must name the disposable server}"

command -v curl >/dev/null 2>&1 || {
  echo "curl is required for the real GameAP probe" >&2
  exit 2
}

if [ "$GAMEAP_LIFECYCLE_CONSENT" != I_UNDERSTAND_DISPOSABLE_LIFECYCLE ]; then
  echo "invalid lifecycle consent" >&2
  exit 2
fi
if [ "$GAMEAP_DISPOSABLE_SERVER_ID" != "$GAMEAP_TEST_SERVER_ID" ]; then
  echo "GAMEAP_TEST_SERVER_ID must equal the explicitly disposable server ID" >&2
  exit 2
fi
case "$GAMEAP_BASE_URL" in
  https://*) ;;
  http://127.0.0.1:*|http://localhost:*)
    authority=${GAMEAP_BASE_URL#http://}
    authority=${authority%%/*}
    case "${authority#*:}" in
      ''|*[!0-9]*) echo "invalid localhost port" >&2; exit 2 ;;
    esac ;;
  *) echo "GAMEAP_BASE_URL must use HTTPS (HTTP is allowed only for localhost fixtures)" >&2; exit 2 ;;
esac
command -v jq >/dev/null 2>&1 || {
  echo "jq is required to verify lifecycle status postconditions" >&2
  exit 2
}

server=$GAMEAP_TEST_SERVER_ID
node=$GAMEAP_TEST_NODE_ID
for id in "$server" "$node"; do
  case "$id" in
    0*|*[!0-9]*) echo "server and node IDs must be positive integers" >&2; exit 2 ;;
  esac
done

base=${GAMEAP_BASE_URL%/}
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

request() {
  printf 'Authorization: Bearer %s\n' "${3:-$GAMEAP_PAT}" |
    curl --disable --globoff --fail --silent --show-error --max-time 15 --header @- \
      --request "$1" "$base/api/$2" >"$tmp"
}

process_active() {
  request GET "servers/$server/status" || return 1
  # jq -e treats boolean false as failure, but "false" is a valid initial state.
  jq -er '.processActive | select(type == "boolean") | tostring' "$tmp"
}

wait_status() {
  remaining=30
  while [ "$remaining" -gt 0 ]; do
    current=$(process_active) || return 1
    if [ "$current" = "$1" ]; then return 0; fi
    remaining=$((remaining - 1))
    sleep 2
  done
  echo "lifecycle status did not reach processActive=$1" >&2
  return 1
}

lifecycle() {
  case "$1" in
    start) task=gsstart; expected=true ;;
    restart) task=gsrest; expected=true ;;
    stop) task=gsstop; expected=false ;;
  esac
  pending=$1
  request POST "servers/$server/$1" || return 1
  task_id=$(jq -er '.gdaemonTaskId | select(type == "number" and . > 0 and . == floor)' "$tmp") || {
    echo "GameAP did not return a task ID for $1" >&2
    return 1
  }

  # A restart can report processActive=true before its task has even started.
  remaining=30
  while [ "$remaining" -gt 0 ]; do
    request GET "gdaemon_tasks/$task_id" || return 1
    status=$(jq -er --arg id "$task_id" --arg server "$server" --arg node "$node" --arg task "$task" '
      select((.id | tostring) == $id and (.server_id | tostring) == $server and
             (.dedicated_server_id | tostring) == $node and .task == $task) | .status
    ' "$tmp") || {
      echo "GameAP returned an invalid or mismatched $1 task" >&2
      return 1
    }
    case "$status" in
      success) pending=; wait_status "$expected"; return $? ;;
      waiting|working) sleep 2 ;;
      error|canceled)
        pending=
        echo "GameAP $1 task $task_id ended with $status" >&2
        return 1 ;;
      *) echo "GameAP $1 task $task_id returned an unknown status" >&2; return 1 ;;
    esac
    remaining=$((remaining - 1))
  done
  echo "GameAP $1 task $task_id timed out" >&2
  return 1
}

request GET "servers/$server"
jq -e --arg server "$server" --arg node "$node" '
  (.id | tostring) == $server and (.ds_id | tostring) == $node
' "$tmp" >/dev/null || {
  echo "GameAP server does not match the disposable server and node" >&2
  exit 1
}

# Only the daemon probe needs the administrator session.
request GET "nodes/$node/daemon" "$GAMEAP_ADMIN_TOKEN"
jq -e --arg node "$node" '
  (.id | tostring) == $node and .connection_type == "grpc" and
  (.version.version | type == "string" and test("^v?4\\."))
' "$tmp" >/dev/null || {
  echo "GameAP node is not connected through a GameAP 4.x gRPC daemon" >&2
  exit 1
}

request GET "file-manager/$server/initialize"
jq -e '.result.status == "success" and .config.disks.server.driver == "gameap"' "$tmp" >/dev/null || {
  echo "GameAP file manager did not initialize the disposable server" >&2
  exit 1
}

original=$(process_active)
pending=
restore() {
  # Never queue a compensating action while another task might still execute.
  if [ -n "$pending" ]; then
    echo "GameAP $pending outcome unknown, verify server $server manually" >&2
    return 1
  fi
  current=$(process_active) || return 1
  if [ "$current" = "$original" ]; then return 0; fi
  if [ "$original" = true ]; then lifecycle start; else lifecycle stop; fi
}
cleanup() {
  result=$?
  trap - EXIT
  if ! restore; then
    echo "FAILED: could not restore original running state" >&2
    result=1
  fi
  rm -f "$tmp"
  exit "$result"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if [ "$original" = true ]; then lifecycle stop; fi
lifecycle start
lifecycle restart
if [ "$original" = false ]; then lifecycle stop; fi
wait_status "$original"
trap 'rm -f "$tmp"' EXIT
echo "KITSUNEBI_GAMEAP_LIFECYCLE_ATTESTED=1"
echo "real GameAP 4.x lifecycle contract passed; disposable server restored"
