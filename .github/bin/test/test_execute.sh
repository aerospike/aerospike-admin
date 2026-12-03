#!/usr/bin/env bash
# Same post-install checks as test_execute.bats, for hosts without bats.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
# shellcheck source=.github/bin/test/version_lib.sh
. "$SCRIPT_DIR/version_lib.sh"
# shellcheck source=.github/bin/test/openssl_lib.sh
. "$SCRIPT_DIR/openssl_lib.sh"

expected="$(expected_version "$REPO_ROOT/VERSION")"

for tool in asadm asinfo; do
	"$tool" --help >/dev/null
	out="$("$tool" --version 2>&1)"
	if [[ "$out" == *"legacy provider failed to load"* ]]; then
		echo "error: $tool: OpenSSL's legacy provider failed to load" >&2
		exit 1
	fi
	assert_version_output "$out" "$expected"
	echo "$tool reports $(expected_version_lines "$expected" | tr '\n' ' ')(from $expected)"
done

if [ "$(uname)" = Linux ]; then
	bundle="$(installed_bundle)"
	bundled="$(bundled_openssl "$bundle")"
	if [ -n "$bundled" ]; then
		echo "error: asadm ships its own OpenSSL: $bundled" >&2
		exit 1
	fi

	if [ -n "$(installed_package_kind)" ] && [ -n "${ASADM_DISTRO:-}" ]; then
		expected_depends="$(expected_openssl_depends "$REPO_ROOT" "$ASADM_DISTRO")"
		declared_depends="$(installed_openssl_depends)"
		if [ "$declared_depends" != "$expected_depends" ]; then
			echo "error: the package declares '$declared_depends', expected '$expected_depends'" >&2
			exit 1
		fi
		echo "the package depends on $declared_depends"
		if [ "$(installed_package_kind)" = rpm ]; then
			if ! command -v objdump >/dev/null; then
				echo "error: objdump (binutils) is needed to read the OpenSSL symbol versions the bundle imports" >&2
				exit 1
			fi
			needed="$(highest_openssl3_minor "$bundle")"
			declared="$(sed -nE 's/^openssl-libs >= 1:3\.([0-9]+).*/\1/p' <<<"$declared_depends")"
			if [ "${declared:-0}" -lt "$needed" ]; then
				echo "error: the bundle imports OPENSSL_3.$needed symbols but the rpm requires: $declared_depends" >&2
				exit 1
			fi
		fi
	fi
fi

case "${ASADM_DISTRO:-}" in
el9 | el10 | amzn2023)
	if ! host_enforces_fips_mode; then
		echo "error: the host OpenSSL does not enforce FIPS mode under OPENSSL_FORCE_FIPS_MODE=1" >&2
		exit 1
	fi
	if [ "$(installed_package_kind)" = rpm ]; then
		unverifiable="$(rpm_files_failing_fips_verify)"
		if [ -n "$unverifiable" ]; then
			echo "error: rpm cannot verify these files with the host OpenSSL in FIPS mode, so the rpm will not install on a FIPS host:" >&2
			echo "$unverifiable" >&2
			exit 1
		fi
		echo "the rpm's files verify with the host OpenSSL in FIPS mode"
	fi
	for tool in asadm asinfo; do
		out="$(OPENSSL_FORCE_FIPS_MODE=1 "$tool" --version 2>&1)"
		assert_version_output "$out" "$expected"
		echo "$tool starts with the host OpenSSL in FIPS mode"
	done

	status=0
	out="$(OPENSSL_FORCE_FIPS_MODE=1 asinfo -h 127.0.0.1:3000 -v build 2>&1)" || status=$?
	if [[ "$out" == *Traceback* ]] || { [ "$status" -ne 0 ] && [[ "$out" != *"Not able to connect any cluster"* ]]; }; then
		echo "error: asinfo failed to run asadm with the host OpenSSL in FIPS mode: $out" >&2
		exit 1
	fi
	echo "asinfo runs asadm with the host OpenSSL in FIPS mode"

	logs="$(mktemp -d)"
	write_ticker_log "$logs"
	out="$(OPENSSL_FORCE_FIPS_MODE=1 asadm -l -f "$logs" -e 'grep -s cluster-size -u' 2>&1)"
	rm -rf "$logs"
	if [ "$(grep -c 'cluster-size 1' <<<"$out")" -ne 1 ]; then
		echo "error: the log analyzer's grep -u failed with the host OpenSSL in FIPS mode: $out" >&2
		exit 1
	fi
	echo "the log analyzer's MD5 works with the host OpenSSL in FIPS mode"

	chacha=(-h 127.0.0.1:localhost:3000 --tls-enable --tls-protocols TLSv1.2
		--tls-cipher-suite ECDHE-RSA-CHACHA20-POLY1305 -e info)
	status=0
	out="$(OPENSSL_FORCE_FIPS_MODE=1 asadm "${chacha[@]}" 2>&1)" || status=$?
	if [ "$status" -eq 0 ] || [[ "$out" != *"no cipher match"* ]]; then
		echo "error: asadm accepted ChaCha20 with the host OpenSSL in FIPS mode: $out" >&2
		exit 1
	fi
	echo "asadm's TLS refuses ChaCha20 with the host OpenSSL in FIPS mode"
	status=0
	out="$(asadm "${chacha[@]}" 2>&1)" || status=$?
	if [[ "$out" == *"no cipher match"* || "$out" == *Traceback* ]] ||
		{ [ "$status" -ne 0 ] && [[ "$out" != *"Not able to connect any cluster"* ]]; }; then
		echo "error: without FIPS mode asadm failed before connecting: $out" >&2
		exit 1
	fi
	;;
esac
