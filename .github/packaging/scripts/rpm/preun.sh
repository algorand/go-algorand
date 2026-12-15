#!/bin/sh
# Pre-uninstall script for the algorand rpm package

# Systemd pre-uninstall actions (equivalent to %systemd_preun)
if [ "$1" -eq 0 ] 2>/dev/null; then
    # Package removal (not upgrade) - $1 is 0 for rpm removal
    systemctl --no-reload disable algorand.service >/dev/null 2>&1 || true
    systemctl stop algorand.service >/dev/null 2>&1 || true
    systemctl --no-reload disable 'algorand@*' >/dev/null 2>&1 || true
    systemctl stop 'algorand@*' >/dev/null 2>&1 || true
fi
