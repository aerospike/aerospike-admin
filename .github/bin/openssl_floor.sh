#!/usr/bin/env bash
# Print a distro's OpenSSL floor (OPENSSL_FLOOR_<distro>) from pkg/Makefile,
# shape-checked as in macos_min_version.sh. With -minor, print only its minor
# version (2 for 3.2.2).
#
# Usage: openssl_floor.sh [-minor] <distro> [<makefile>]
set -euo pipefail

part=full
if [[ "${1:-}" == -minor ]]; then
	part=minor
	shift
fi
distro="${1:-}"
if [[ ! "$distro" =~ ^[a-z0-9]+$ ]]; then
	echo "usage: openssl_floor.sh [-minor] <distro> [<makefile>]; got distro '$distro'" >&2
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

if [[ "$part" == minor ]]; then
	printf '%s\n' "${BASH_REMATCH[1]}"
else
	printf '%s\n' "$floor"
fi
