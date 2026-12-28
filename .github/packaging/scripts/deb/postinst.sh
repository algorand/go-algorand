#!/bin/sh
# Post-installation script for the algorand deb package

# Create algorand system user and group
# Use useradd/groupadd which are more universally available than adduser
if ! getent group algorand >/dev/null 2>&1; then
    groupadd --system algorand >/dev/null 2>&1 || true
fi
if ! getent passwd algorand >/dev/null 2>&1; then
    useradd --system --gid algorand --home-dir /var/lib/algorand --no-create-home --shell /usr/sbin/nologin algorand >/dev/null 2>&1 || true
fi
chown -R algorand:algorand /var/lib/algorand

if [ "$1" = "configure" ] || [ "$1" = "abort-upgrade" ] || [ "$1" = "abort-deconfigure" ] || [ "$1" = "abort-remove" ]; then
    # Enabling only writes symlinks, so it runs without a running systemd
    # (chroot, container or image build) and the service starts on first boot.
    # This will only remove masks created by deb-systemd-helper on removal.
    deb-systemd-helper unmask algorand.service >/dev/null || true

    # was-enabled defaults to true, so new installations run enable.
    if deb-systemd-helper --quiet was-enabled algorand.service; then
        deb-systemd-helper enable algorand.service >/dev/null || true
    else
        deb-systemd-helper update-state algorand.service >/dev/null || true
    fi

    if [ -d /run/systemd/system ]; then
        systemctl --system daemon-reload >/dev/null || true
        if [ -n "$2" ]; then
            # Upgrade: restart services
            deb-systemd-invoke restart algorand@\* >/dev/null || true
            deb-systemd-invoke restart algorand.service >/dev/null || true
        else
            # Fresh install: start service
            deb-systemd-invoke start algorand.service >/dev/null || true
        fi
    fi
fi
