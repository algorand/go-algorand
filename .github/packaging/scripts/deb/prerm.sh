#!/bin/sh
# Pre-removal script for the algorand deb package

# Stop services before removal
if [ -d /run/systemd/system ] && [ "$1" = remove ]; then
    deb-systemd-invoke stop algorand.service >/dev/null || true
    deb-systemd-invoke stop algorand@\* >/dev/null || true
fi
