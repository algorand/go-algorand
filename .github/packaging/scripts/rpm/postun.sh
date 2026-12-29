#!/bin/sh
# Post-uninstall script for the algorand rpm package

# Systemd post-uninstall actions (equivalent to %systemd_postun_with_restart)
systemctl daemon-reload >/dev/null 2>&1 || true

if [ "$1" -ge 1 ] 2>/dev/null; then
    # Upgrade ($1 >= 1 for rpm upgrade): restart services
    systemctl try-restart algorand.service >/dev/null 2>&1 || true
    systemctl try-restart 'algorand@*' >/dev/null 2>&1 || true
fi
