#!/bin/sh
# Pre-uninstall script for the algorand rpm package

# Systemd pre-uninstall actions (equivalent to %systemd_preun)
if [ "$1" -eq 0 ] 2>/dev/null; then
    # Package removal (not upgrade) - $1 is 0 for rpm removal.
    #
    # When another channel's package takes the place of this one in one
    # transaction (dnf swap or --allowerasing), it is installed and its post
    # script has run before this script, and it ships the same unit.
    # Disabling or stopping here would leave its service disabled, so restart
    # the service onto the new binaries instead.
    variants=$(rpm -q --qf '%{NAME}\n' algorand algorand-beta algorand-nightly algorand-dev 2>/dev/null | grep -c '^algorand' || true)
    if [ "${variants}" -ge 2 ]; then
        systemctl try-restart algorand.service >/dev/null 2>&1 || true
        systemctl try-restart 'algorand@*' >/dev/null 2>&1 || true
        exit 0
    fi
    systemctl --no-reload disable algorand.service >/dev/null 2>&1 || true
    systemctl stop algorand.service >/dev/null 2>&1 || true
    systemctl --no-reload disable 'algorand@*' >/dev/null 2>&1 || true
    systemctl stop 'algorand@*' >/dev/null 2>&1 || true
fi
