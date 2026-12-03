#!/usr/bin/env bash
# OpenSSL checks shared by test_execute.bats and test_execute.sh, so the two
# cannot drift. Each function prints its answer or returns a status; none exits.

# installed_bundle: the directory the installed asadm runs from.
installed_bundle() {
	dirname "$(readlink -f "$(command -v asadm)")"
}

# bundled_openssl <bundle>: OpenSSL libraries or modules shipped in the bundle,
# including the renamed copies auditwheel puts in a wheel's .libs directory.
bundled_openssl() {
	find "$1" \( -name 'libssl*.so*' -o -name 'libcrypto*.so*' -o -path '*/ossl-modules/*' \)
}

# highest_openssl3_minor <bundle>: N of the highest OPENSSL_3.N symbol version
# the bundle imports, or 0 when it imports none newer than OPENSSL_3.0.
highest_openssl3_minor() {
	local minor
	minor="$({ find "$1" -name '*.so*' -type f -exec objdump -T {} + 2>/dev/null || true; } |
		sed -nE 's/.*OPENSSL_3\.([0-9]+).*/\1/p' | sort -n | tail -1)"
	printf '%s\n' "${minor:-0}"
}

# installed_package_kind: rpm or deb, whichever installed aerospike-asadm.
installed_package_kind() {
	if command -v rpm >/dev/null && rpm -q aerospike-asadm >/dev/null 2>&1; then
		echo rpm
	elif command -v dpkg-query >/dev/null && dpkg-query -W aerospike-asadm >/dev/null 2>&1; then
		echo deb
	fi
}

# installed_openssl_depends: the installed package's OpenSSL dependency, one
# entry per line, e.g. "openssl-libs >= 1:3.2.2" or "libssl3 | libssl3t64".
installed_openssl_depends() {
	case "$(installed_package_kind)" in
	rpm) rpm -q --requires aerospike-asadm | grep '^openssl-libs' || true ;;
	deb) dpkg-query -W -f='${Depends}\n' aerospike-asadm | tr ',' '\n' | sed 's/^ *//' | grep libssl || true ;;
	esac
}

# expected_openssl_depends <repo root> <distro>: the dependency pkg/Makefile
# declares for <distro>'s package, given which package manager installed it.
expected_openssl_depends() {
	case "$(installed_package_kind)" in
	rpm)
		local floor
		if floor="$("$1/.github/bin/openssl_floor.sh" "$2" 2>/dev/null)"; then
			echo "openssl-libs >= 1:$floor"
		else
			echo openssl-libs
		fi
		;;
	deb)
		case "$2" in
		ubuntu20.04) echo libssl1.1 ;;
		*) echo "libssl3 | libssl3t64" ;;
		esac
		;;
	esac
}

# host_enforces_fips_mode: the host OpenSSL serves SHA-256 and refuses MD5 under
# OPENSSL_FORCE_FIPS_MODE=1.
host_enforces_fips_mode() {
	OPENSSL_FORCE_FIPS_MODE=1 openssl sha256 /dev/null >/dev/null 2>&1 &&
		! OPENSSL_FORCE_FIPS_MODE=1 openssl md5 /dev/null >/dev/null 2>&1
}

# rpm_files_failing_fips_verify: the installed rpm's files, other than config
# files, whose digest rpm cannot verify or match with OpenSSL in FIPS mode.
rpm_files_failing_fips_verify() {
	OPENSSL_FORCE_FIPS_MODE=1 rpm -V aerospike-asadm | awk 'substr($0, 3, 1) ~ /[?5]/ && $2 != "c"' || true
}

# write_ticker_log <dir>: two server log lines that differ only in timestamp,
# which `grep -u` collapses into one through the log analyzer's MD5.
write_ticker_log() {
	mkdir -p "$1"
	printf '%s\n' \
		"Nov 16 2026 08:00:00 GMT: INFO (info): (ticker.c:160) cluster-size 1" \
		"Nov 16 2026 08:00:01 GMT: INFO (info): (ticker.c:160) cluster-size 1" \
		>"$1/aerospike.log"
}
