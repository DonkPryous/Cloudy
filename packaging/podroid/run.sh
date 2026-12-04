#!/bin/sh
set -eu
# Run inside the existing Linux guest. Never starts/stops/reconfigures its VM.
# Creates the long-lived container detached with a restart policy (exit status 0
# only means podman created it: callers must check that it keeps running); pass
# --foreground first to run it attached (no restart policy) for debugging.
mode=detached
if [ "${1:-}" = "--foreground" ]; then mode=foreground; shift; fi
image=${1:?usage: run.sh [--foreground] IMAGE_DIGEST PRIVATE_STATE_DIRECTORY}
state=${2:?private state directory required}
case "$image" in *@sha256:*|sha256:*) ;; *) echo 'immutable image digest required' >&2; exit 1;; esac
digest=${image##*@}; digest=${digest#sha256:}
test "${#digest}" = 64 || { echo 'SHA256 digest must contain 64 hex characters' >&2; exit 1; }
case "$digest" in *[!a-f0-9]*) echo 'invalid SHA256 digest' >&2; exit 1;; esac
case "$state" in /*) ;; *) echo 'absolute private state directory required' >&2; exit 1;; esac
test -d "$state" && test ! -L "$state" || { echo 'prepare a private real state directory first' >&2; exit 1; }
test "$(stat -c %a "$state")" = 700 || { echo 'state mode must be 0700' >&2; exit 1; }
test "$(stat -c %u "$state")" = 65532 || { echo 'state must be owned by container UID 65532 inside guest' >&2; exit 1; }
if podman container exists cloudy-app; then
  echo 'cloudy-app exists; inspect before retrying' >&2; exit 1
else
  status=$?
  test "$status" = 1 || { echo 'container state unavailable; refusing create/retry' >&2; exit 1; }
fi
if [ "$mode" = detached ]; then set -- -d --restart=unless-stopped; else set --; fi
# UML stalls while the periodic CPU quota suspends the connector. Allow it to run on
# up to two of the guest CPUs available to this launcher without a periodic quota.
if cpus=$(awk '
  FILENAME == ARGV[1] && /^vendor_id[[:space:]]*:[[:space:]]*User Mode Linux$/ { uml = 1 }
  FILENAME == ARGV[2] && /(^|[[:space:]])cpuset([[:space:]]|$)/ { cpuset = 1 }
  FILENAME == ARGV[3] && /^Cpus_allowed_list:/ && uml && cpuset {
    split($2, groups, ",")
    split(groups[1], first, "-")
    if (first[2] != "") print first[1] "," (first[1] + 1)
    else if (groups[2] != "") {
      split(groups[2], second, "-")
      print first[1] "," second[1]
    } else print first[1]
  }
' /proc/cpuinfo /sys/fs/cgroup/cgroup.controllers /proc/self/status 2>/dev/null) && [ -n "$cpus" ]; then
  set -- "$@" --cpuset-cpus "$cpus"
else
  set -- "$@" --cpus=2
fi
# The serve command lives here, not in the image: the Termux bridge is added only when its identity
# was transferred (a Podroid-only install has none), the panel only when `cloudy panel enable` stored
# panel.json. That panel is the one published port. Podroid's port forward reaches the VM, and the
# guest cannot know which of its addresses that is, so the port listens on all guest addresses: the
# same reach as the forward, which the owner added consciously. 18893 is panelVMPort in the controller.
serve="serve --data-dir /var/lib/cloudy/state --engine /usr/local/bin/cloudy-net --engine-start-timeout 240s"
if [ -f "$state/reverse/client.pem" ]; then serve="$serve --reverse-address 10.0.2.2:18889"; fi
if [ -f "$state/panel.json" ]; then set -- "$@" -p 18893:18893/tcp; serve="$serve --panel-listen 0.0.0.0:18893"; fi
exec podman run "$@" --name cloudy-app --label io.cloudy.owner=cloudy \
  --user 65532:65532 --cap-drop=ALL --security-opt=no-new-privileges \
  --read-only --pids-limit=128 --memory=512m \
  --tmpfs /tmp:rw,noexec,nosuid,size=32m --tmpfs /run:rw,noexec,nosuid,size=8m \
  --mount "type=bind,src=$state,dst=/var/lib/cloudy/state" \
  "$image" $serve
