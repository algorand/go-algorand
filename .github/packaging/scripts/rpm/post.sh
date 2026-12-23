#!/bin/sh
# Post-installation script for the algorand rpm package

# Set ownership of data directory
chown -R algorand:algorand /var/lib/algorand

# Systemd post-install actions (equivalent to %systemd_post)
if [ "$1" -eq 1 ] 2>/dev/null; then
    # Initial installation ($1 is 1). preset only writes symlinks, so it also
    # runs without a running systemd (chroot, container or image build).
    #
    # When this package takes the place of another channel's package in one
    # transaction (dnf swap or --allowerasing), that package is still
    # installed here and ships the same unit, whose enabled state is kept
    # rather than reset to the preset policy.
    variants=$(rpm -q --qf '%{NAME}\n' algorand algorand-beta algorand-nightly algorand-dev 2>/dev/null | grep -c '^algorand' || true)
    if [ "${variants}" -lt 2 ]; then
        systemctl preset algorand.service >/dev/null 2>&1 || true
    fi
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
