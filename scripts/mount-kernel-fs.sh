#!/bin/bash
# Mount the kernel filesystems that bpftrace and bpftool need. Safe to run any number of times.
# As root (e.g. in a plain Docker container), run commands directly: sudo may not be installed.
[ "$(id -u)" -eq 0 ] && sudo() { "$@"; }
mount_fs() {
  local type=$1 dir=$2
  if mountpoint -q "$dir"; then
    echo "$type already mounted on $dir"
  elif sudo mkdir -p "$dir" && sudo mount -t "$type" "$type" "$dir"; then
    echo "$type mounted on $dir"
  else
    echo "WARNING: could not mount $type on $dir" >&2
  fi
}
mount_fs tracefs /sys/kernel/tracing
mount_fs debugfs /sys/kernel/debug
mount_fs bpf /sys/fs/bpf
