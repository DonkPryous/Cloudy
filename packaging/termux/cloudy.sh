#!/data/data/com.termux/files/usr/bin/sh
set -eu
# No package installation, shared service changes or automatic boot hooks.
root=${CLOUDY_INSTALL_ROOT:-"$HOME/.local/share/cloudy"}
case "$root" in /*) ;; *) echo 'cloudy: installation root must be absolute' >&2; exit 1;; esac
test -f "$root/CURRENT" || { echo 'cloudy: install a signed bundle first' >&2; exit 1; }
IFS= read -r version < "$root/CURRENT"
case "$version" in ''|.|..|*[!a-zA-Z0-9._+-]*) echo 'cloudy: unsafe release pointer' >&2; exit 1;; esac
release="$root/releases/$version"
test -d "$release" && test ! -L "$release" || exit 1
command=${1:-serve}
if [ "$#" -gt 0 ]; then shift; fi
case "$command" in
  setup|serve|doctor|hostbridge|bridge-init) exec "$release/cloudy" "$command" --data-dir "$root/state" "$@" ;;
  *) echo 'cloudy: supported commands: setup serve doctor hostbridge bridge-init' >&2; exit 1;;
esac
