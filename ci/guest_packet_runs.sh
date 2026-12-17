#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Guest-side packet runs for release qualification.
#
# Invoked inside the qualification guest (vng --exec, as root) by
# ci/qualification_producer.py run-packets with:
#   guest_packet_runs.sh <qsdir> <object> <pin> <map> <repeat1> <repeat2>
# <qsdir> is the staged directory (mounted read-write in the guest),
# <object> the counter object, <pin> the program pin path, <map> the
# counting map name, and <repeat1>/<repeat2> the two burst sizes.
# The script loads the program, zeroes the cell from userspace (the
# init leg), executes one bpftool prog run burst per repeat count,
# and dumps the map after each burst. Both bursts share the one
# loaded program and map, so the second dump observes the running
# total. Any tool failure fails closed with exit 2; the host-side
# producer parses the section output and refuses anything short.
set -euo pipefail

qsdir=$1
object=$2
pin=$3
map=$4
r1=$5
r2=$6
cpuinfo=${QS_CPUINFO:-/proc/cpuinfo}
bpftool=${BPFTOOL:-bpftool}

fail() {
    echo "guest_packet_runs: $*" >&2
    exit 2
}

is_positive() {
    case $1 in
        '' | *[!0-9]* | 0*) return 1 ;;
        *) return 0 ;;
    esac
}
is_positive "$r1" && is_positive "$r2" \
    || fail "repeat counts must be positive integers, got '$r1' and '$r2'"
command -v "$bpftool" >/dev/null || fail "bpftool is missing"
command -v python3 >/dev/null || fail "python3 is missing (needed to compact map dumps)"

echo "== cpu =="
grep -m1 'model name' "$cpuinfo" || fail "no cpu model in $cpuinfo"

pkt=$(mktemp /tmp/qs-pkt.XXXXXX)
trap 'rm -f "$pkt"' EXIT
# One 64-byte Ethernet frame: locally-administered MACs, IPv4
# ethertype, zero payload. The counter ignores the content.
printf '\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02\x08\x00' >"$pkt"
head -c 50 /dev/zero >>"$pkt"

echo "== load =="
"$bpftool" prog load "$object" "$pin" type xdp || fail "prog load failed"
map_id=$("$bpftool" -j map show | MAP="$map" python3 -c '
import json, os, sys
maps = json.load(sys.stdin)
want = os.environ["MAP"]
ids = [m["id"] for m in maps if isinstance(m, dict) and m.get("name") == want]
if len(ids) != 1:
    sys.exit("map %r found %d times" % (want, len(ids)))
print(ids[0])') || fail "cannot resolve map $map"
"$bpftool" map update id "$map_id" key 0 0 0 0 value 0 0 0 0 0 0 0 0 || fail "map init failed"

burst() {
    n=$1
    echo "== run x$n =="
    out=$("$bpftool" prog run pinned "$pin" data_in "$pkt" repeat "$n") || fail "prog run x$n failed"
    line=$(printf '%s\n' "$out" | grep -m1 '^Return value:') || fail "prog run x$n printed no return value"
    printf '%s\n' "$line"
    case "$line" in
        'Return value: 2,'*) ;;
        *) fail "prog run x$n did not return XDP_PASS: $line" ;;
    esac
    echo "== map after x$n =="
    "$bpftool" -j map dump id "$map_id" | python3 -c 'import json, sys; print(json.dumps(json.load(sys.stdin)))' \
        || fail "map dump after x$n failed"
}

burst "$r1"
burst "$r2"

echo "== unload =="
rm -f "$pin"
if test -e "$pin"; then
    fail "pin $pin survived unload"
fi
exit 0
