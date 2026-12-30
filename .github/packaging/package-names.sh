#!/bin/sh
# Prints the Linux package names for a release channel as NAME=value lines,
# for $GITHUB_ENV or `export`. Stable packages are unsuffixed and every other
# channel appends -<channel>, as scripts/compute_package_name.sh does.
#
# Each package conflicts with its variants for the other three channels, so
# two channels cannot be installed together. The deb packages also replace
# them, so installing one channel swaps out another. The rpm packages do not:
# changing channel there takes `dnf swap` or `dnf install --allowerasing`.
#
# Usage: package-names.sh <stable|beta|nightly|dev>

set -e

CHANNEL=$1
case "${CHANNEL}" in
    stable|beta|nightly|dev) ;;
    *) echo "package-names.sh: unknown channel '${CHANNEL}'" >&2; exit 1 ;;
esac

# name <channel> <base>
name() {
    if [ "$1" = stable ]; then echo "$2"; else echo "$2-$1"; fi
}

echo "PKG_NAME=$(name "${CHANNEL}" algorand)"
echo "DEVTOOLS_PKG_NAME=$(name "${CHANNEL}" algorand-devtools)"
i=0
for other in stable beta nightly dev; do
    [ "${other}" = "${CHANNEL}" ] && continue
    i=$((i + 1))
    echo "CONFLICTS_PKG_NAME_${i}=$(name "${other}" algorand)"
    echo "CONFLICTS_DEVTOOLS_PKG_NAME_${i}=$(name "${other}" algorand-devtools)"
done
