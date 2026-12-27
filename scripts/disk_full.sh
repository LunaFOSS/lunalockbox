#!/bin/sh
# Run from the workspace root. Only the child namespace sees this mount.
set -eu
LLB_TEST_DISK=$(mktemp -d)
export LLB_TEST_DISK
trap 'rmdir "$LLB_TEST_DISK"' EXIT

unshare --user --map-root-user --mount --propagation private -- sh -ec '
    mount -t tmpfs -o nr_blocks=64,mode=0700,nosuid,nodev,noexec tmpfs "$LLB_TEST_DISK"
    exec cargo test --locked --offline -p lunalockbox --test disk_full "$@" -- --ignored --nocapture
' sh "$@"
