#!/usr/bin/env bash
# Load dm-log-writes (and the tools for file system $1) on a CI runner, or
# fail: the power-cut test must never pass by skipping.
set -eu
fs="${1:?usage: dm-log-writes.sh ext4|xfs}"
uname -r
if [ "$fs" = xfs ]; then
  sudo apt-get update -q
  sudo apt-get install -y -q xfsprogs
fi
if ! sudo modprobe dm-log-writes; then
  echo "dm-log-writes is not loaded; trying linux-modules-extra-$(uname -r)"
  sudo apt-get update -q
  sudo apt-get install -y -q "linux-modules-extra-$(uname -r)" || true
fi
if ! sudo modprobe dm-log-writes; then
  echo "::error::this runner's kernel ($(uname -r)) has no dm-log-writes module"
  exit 1
fi
if ! sudo dmsetup targets | grep -q '^log-writes'; then
  echo "::error::dm-log-writes loaded, and device-mapper lists no log-writes target"
  sudo dmsetup targets
  exit 1
fi
sudo dmsetup targets | grep '^log-writes'
