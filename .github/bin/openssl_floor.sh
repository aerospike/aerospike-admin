#!/usr/bin/env bash
# Print a distro's OpenSSL floor (OPENSSL_FLOOR_<distro>) from pkg/Makefile,
# shape-checked as in macos_min_version.sh. -minor prints only its minor version
# (2 for 3.2.2). -check prints nothing on success and fails unless the installed
# openssl-libs is on the floor's 3.N line and at or above the floor.
#
# Usage: openssl_floor.sh [-minor|-check] <distro> [<makefile>]
set -euo pipefail

mode=full
case "${1:-}" in
-minor | -check)
	mode="${1#-}"
	shift
	;;
esac
distro="${1:-}"
if [[ ! "$distro" =~ ^[a-z0-9]+$ ]]; then
	echo "usage: openssl_floor.sh [-minor|-check] <distro> [<makefile>]; got distro '$distro'" >&2
	exit 1
fi
makefile="${2:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/pkg/Makefile}"
if [[ ! -f "$makefile" ]]; then
	echo "error: no makefile at $makefile" >&2
	exit 1
fi

floor=$(sed -n "s/^OPENSSL_FLOOR_${distro}[[:space:]]*=[[:space:]]*//p" "$makefile")
if [[ ! "$floor" =~ ^3\.([0-9]+)\.[0-9]+$ ]]; then
	echo "error: OPENSSL_FLOOR_${distro} missing or malformed in $makefile: '$floor'" >&2
	exit 1
fi
floor_minor="${BASH_REMATCH[1]}"

case "$mode" in
full) printf '%s\n' "$floor" ;;
minor) printf '%s\n' "$floor_minor" ;;
check)
	ver="$(rpm -q --qf '%{VERSION}' openssl-libs)"
	lowest="$(printf '%s\n' "$floor" "$ver" | sort -V | head -1)"
	if [[ "${ver%.*}" != "${floor%.*}" || "$lowest" != "$floor" ]]; then
		echo "error: openssl-libs ${ver} is not on the ${floor%.*} line at or above ${floor} (OPENSSL_FLOOR_${distro} in $makefile). Build and test ${distro} in the image the workflows name, or move the floor." >&2
		exit 1
	fi
	;;
esac
