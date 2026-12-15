#!/bin/sh
# Post-installation script for the algorand rpm package

# Set ownership of data directory
chown -R algorand:algorand /var/lib/algorand

# Systemd post-install actions (equivalent to %systemd_post)
if [ "$1" -eq 1 ] 2>/dev/null; then
    # Initial installation ($1 is 1). preset only writes symlinks, so it also
    # runs without a running systemd (chroot, container or image build).
    systemctl preset algorand.service >/dev/null 2>&1 || true
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
