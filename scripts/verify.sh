#!/bin/bash
# Runs every Chapter 5 step in order and reports PASS/FAIL. Run from the repo root: ./scripts/verify.sh
set -u
# As root (e.g. in a plain Docker container), run commands directly: sudo may not be installed.
[ "$(id -u)" -eq 0 ] && sudo() { "$@"; }
cd "$(dirname "$0")/../chapter-5"
ARCH_INC="/usr/include/$(uname -m)-linux-gnu"
fails=0
step() { echo; echo "##### $*"; }
ok()   { echo "PASS: $*"; }
ko()   { echo "FAIL: $*"; fails=$((fails + 1)); }

step "Environment"
bash ../scripts/mount-kernel-fs.sh
mountpoint -q /sys/kernel/tracing && ok "tracefs mounted (needed by bpftrace tracepoints)" || ko "tracefs not mounted on /sys/kernel/tracing"
uname -srm
clang --version | head -1
bpftool version | head -1
bpftrace --version
sudo bpftool prog list >/dev/null 2>&1 && ok "bpftool can list programs (privileged)" || ko "bpftool prog list failed: container not privileged?"
echo "eBPF programs already loaded: $(sudo bpftool prog list 2>/dev/null | grep -cE '^[0-9]+:')"

step "5.1 bpftrace one-liner: every time sudo starts"
sudo timeout -s INT 4 bpftrace -e 'tracepoint:sched:sched_process_exec /comm == "sudo"/ { printf("%s started, PID %d\n", comm, pid); }' >/tmp/bt.out 2>&1 &
BT=$!
sleep 2
ls / >/dev/null
if type -P sudo >/dev/null; then
  command sudo -n ls / >/dev/null
else
  # Root without sudo installed: exec a stand-in named sudo so the filter has something to match.
  cp "$(type -P true)" /tmp/sudo && /tmp/sudo
fi
wait $BT
cat /tmp/bt.out
grep -q '^sudo started, PID [0-9]' /tmp/bt.out && ok "bpftrace saw 'sudo' start" || ko "bpftrace did not print 'sudo started'"
grep -q '^ls started' /tmp/bt.out && ko "filter let 'ls' through" || true

step "5.3 build"
clang -O2 -g -target bpf -I"$ARCH_INC" -c drop_ping.c -o drop_ping.o && ok "compiled drop_ping.o" || ko "clang failed"

step "Before: ping works"
ping -c 2 -W 1 127.0.0.1 >/dev/null && ok "ping replies before loading" || ko "ping fails before loading"

step "Load on lo"
sudo ip link set dev lo xdpgeneric obj drop_ping.o sec xdp && ok "attached to lo" || ko "ip link load failed"
sudo ip link show dev lo
sudo ip link show dev lo | grep -q "name drop_ping" && ok "ip link shows the drop_ping program" || ko "ip link does not show the program name"
sudo bpftool prog list name drop_ping
sudo bpftool prog list name drop_ping | grep -q "xdp  name drop_ping" && ok "bpftool lists the drop_ping program" || ko "bpftool does not list drop_ping"

step "After: ping is dropped"
if ping -c 3 -W 1 127.0.0.1 >/dev/null; then ko "ping still works"; else ok "ping dropped"; fi

step "Read the map"
sudo bpftool map dump name drop_count
sudo bpftool map dump name drop_count | grep -q '"value": 3' && ok "map counted 3 pings" || ko "map value is not 3"

step "Unload"
sudo ip link set dev lo xdpgeneric off
ping -c 1 -W 1 127.0.0.1 >/dev/null && ok "ping works again" || ko "ping still failing after unload"
[ -z "$(sudo bpftool prog list name drop_ping 2>/dev/null)" ] && ok "drop_ping is no longer loaded" || ko "drop_ping is still loaded"

step "Verifier: broken program"
clang -O2 -g -target bpf -I"$ARCH_INC" -c drop_ping_broken.c -o drop_ping_broken.o
if sudo bpftool prog load drop_ping_broken.o /sys/fs/bpf/drop_ping_broken >/tmp/verifier.log 2>&1; then
  ko "broken program was accepted"
  sudo rm -f /sys/fs/bpf/drop_ping_broken
else
  grep -E "invalid access to packet|outside of the packet" /tmp/verifier.log
  grep -q "invalid access to packet" /tmp/verifier.log && ok "verifier rejected the broken program" || ko "unexpected verifier output (see /tmp/verifier.log)"
fi

rm -f drop_ping.o drop_ping_broken.o
echo
[ "$fails" -eq 0 ] && echo "ALL CHECKS PASSED" || echo "$fails CHECK(S) FAILED"
exit "$fails"
