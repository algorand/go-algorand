#!/bin/sh
# Pre-installation script for the algorand rpm package

set -e

# Create algorand system group and user if they don't exist
getent group algorand >/dev/null || \
    groupadd --system algorand >/dev/null
getent passwd algorand >/dev/null || \
    useradd --system --gid algorand --home-dir /var/lib/algorand --no-create-home --shell /usr/sbin/nologin algorand >/dev/null
