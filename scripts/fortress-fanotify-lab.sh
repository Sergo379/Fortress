#!/bin/sh
set -eu

if [ "${FORTRESS_DEDICATED_VM:-}" != 1 ] || [ "$#" != 1 ]; then
    echo 'Use in an authorized Debian/Ubuntu VM with FORTRESS_DEDICATED_VM=1 and the absolute service-binary path.' >&2
    exit 2
fi
case "$1" in /*) ;; *) exit 2 ;; esac
work=$(mktemp -d)
root="$work/root"
mkdir -m 700 "$root"
printf 'fixture\n' > "$root/denied.txt"
printf 'control\n' > "$root/allowed.txt"
pid=
cleanup() {
    if [ -n "$pid" ]; then
        kill -INT "$pid" 2>/dev/null || true
        wait "$pid" || true
    fi
    rm -f "$work/audit.log" "$root/denied.txt" "$root/allowed.txt"
    rmdir "$root" "$work"
}
trap cleanup EXIT
timeout --signal=INT --kill-after=5s 45s "$1" fanotify-lab "$root" --deny-open-for-30s > "$work/audit.log" 2>&1 &
pid=$!
for attempt in 1 2 3 4 5; do
    if grep -q FANOTIFY_LAB_READY "$work/audit.log"; then break; fi
    if ! kill -0 "$pid" 2>/dev/null; then cat "$work/audit.log"; exit 1; fi
    sleep 1
done
grep -q FANOTIFY_LAB_READY "$work/audit.log"
if timeout 2s cat "$root/denied.txt" >/dev/null; then
    echo 'Expected the selected file open to be denied.' >&2
    exit 1
else
    [ "$?" -eq 1 ]
fi
timeout 2s cat "$root/allowed.txt" >/dev/null
sleep 30
timeout 2s cat "$root/denied.txt" >/dev/null
kill -INT "$pid"
wait "$pid" || status=$?
pid=
case "${status:-0}" in 0|124) ;; *) exit "$status" ;; esac
cat "$work/audit.log"
grep -Eq 'denied: [1-9][0-9]*' "$work/audit.log"
