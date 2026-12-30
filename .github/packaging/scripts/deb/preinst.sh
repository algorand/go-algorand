#!/bin/sh
# Pre-installation script for the algorand deb package

set -e

if [ "$1" = install ]; then
    if dpkg-query --list 'algorand*' >/dev/null 2>&1; then
        # A package that this one conflicts with and replaces is marked
        # "deinstall ok installed" while dpkg swaps it out, so match the whole
        # status rather than a substring.
        PKG_INFO=$(dpkg-query --show --showformat='${Package} ${Status}\n' 'algorand*' | grep " install ok installed$" || true)
        if [ -n "$PKG_INFO" ]; then
            # Filter out algorand-indexer and algorand-devtools packages
            INSTALLED_PKG=$(echo "$PKG_INFO" | grep -v -e algorand-indexer -e algorand-devtools | awk '{print $1}' || true)

            if [ -n "$INSTALLED_PKG" ]; then
                printf '\nAlgorand does not currently support multi-distribution installations!\n'
                printf 'To install this package, first remove the existing package:\n\n'
                printf '    sudo apt-get remove %s\n\n' "$INSTALLED_PKG"
                exit 1
            fi
        fi
    fi
fi
