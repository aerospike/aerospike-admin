#!/usr/bin/env bash
# Holds OpenSSL at the EL9/EL10 base image's version, so host-linked extensions
# import no OpenSSL symbols newer than OPENSSL_FLOOR_<distro> (pkg/Makefile),
# while every other package still updates from UBI. UBI keeps only each
# package's newest build, so the script adds the Rocky vault for the base
# image's release beside it. `dnf --nobest` falls back to the vault's older
# builds, and the script installs the named packages from it at exactly the
# held version.
#
# Usage: hold_el_openssl.sh <distro> <package>... A no-op on other distros.
set -euo pipefail

distro="${1:?usage: hold_el_openssl.sh <distro> <package>...}"
shift
case "$distro" in
el9) rel=9.6 ;;
el10) rel=10.0 ;;
*)
	echo "hold_el_openssl: nothing to hold for '${distro}'"
	exit 0
	;;
esac
if [ "$#" -eq 0 ]; then
	echo "usage: hold_el_openssl.sh <distro> <package>..." >&2
	exit 1
fi

# The hold stops dnf from ever updating OpenSSL, which only a throwaway build
# or test container can afford.
if [ ! -f /.dockerenv ] && [ ! -f /run/.containerenv ] && [ -z "${CI:-}" ]; then
	echo "hold_el_openssl: refusing to run outside a container or CI: it stops dnf from updating OpenSSL on this host. Build ${distro} in its UBI image." >&2
	exit 1
fi

bin="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
"$bin/openssl_floor.sh" -check "$distro"

grep -qx 'excludepkgs=openssl\*' /etc/dnf/dnf.conf || printf 'excludepkgs=openssl*\n' >>/etc/dnf/dnf.conf

# Rocky republishes some RHEL builds under a release that sorts higher
# (.el9.0.1, .rocky.0.N), which dnf would prefer to UBI's, so the libraries the
# bundle ships are excluded from the vault and always come from UBI.
# cost=2000 makes dnf take a build from UBI when both repos carry it; priority=
# would instead hide the older vault builds that --nobest falls back to. The
# release keys are vendored so a package and its key never come from one host.
vault="https://dl.rockylinux.org/vault/rocky/${rel}"
: >/etc/yum.repos.d/rocky-vault.repo
for repo in BaseOS AppStream CRB devel; do
	{
		printf '[rocky-vault-%s]\n' "$(tr '[:upper:]' '[:lower:]' <<<"$repo")"
		printf 'name=Rocky Linux %s - %s (vault)\n' "$rel" "$repo"
		printf 'baseurl=%s/%s/%s/os/\n' "$vault" "$repo" "$(uname -m)"
		printf 'gpgcheck=1\n'
		printf 'gpgkey=file://%s/rpm-gpg/RPM-GPG-KEY-Rocky-%s\n' "$bin" "${rel%%.*}"
		printf 'cost=2000\n'
		printf 'excludepkgs=bzip2-libs libffi xz-libs readline ncurses-libs libxcrypt less\n'
		printf 'enabled=1\n\n'
	} >>/etc/yum.repos.d/rocky-vault.repo
done

evr="$(rpm -q --qf '%{VERSION}-%{RELEASE}' openssl-libs)"
specs=()
for pkg in "$@"; do
	specs+=("${pkg}-${evr}")
done
dnf -y --disableexcludes=main install "${specs[@]}"

held="$(rpm -q --qf '%{VERSION}-%{RELEASE}' openssl-libs)"
if [ "$held" != "$evr" ]; then
	echo "hold_el_openssl: openssl-libs moved from ${evr} to ${held}" >&2
	exit 1
fi
echo "hold_el_openssl: ${distro} holds openssl-libs ${evr} (floor $("$bin/openssl_floor.sh" "$distro")); installed ${specs[*]}"
