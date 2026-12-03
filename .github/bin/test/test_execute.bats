#!/usr/bin/env bats
#
# Post-install smoke tests, run against INSTALLED asadm and asinfo.
# Version assertions and EXPECTED_VERSION: see version_lib.sh.

setup() {
  REPO_ROOT="$(cd "$BATS_TEST_DIRNAME/../../.." && pwd)"
  VERSION_FILE="$REPO_ROOT/VERSION"
  load "$BATS_TEST_DIRNAME/version_lib.sh"
  load "$BATS_TEST_DIRNAME/openssl_lib.sh"
}

@test "can run asadm" {
  run asadm --help
  [ "$status" -eq 0 ]
}

@test "asadm reports the version from the VERSION file" {
  local expected
  expected="$(expected_version "$VERSION_FILE")"

  run asadm --version
  [ "$status" -eq 0 ]
  echo "expected (from $expected):"
  expected_version_lines "$expected"
  echo "reported:"
  echo "$output"
  assert_version_output "$output" "$expected"
}

@test "asadm starts without OpenSSL's legacy provider failing to load" {
  # The Intel macOS bundle links its own OpenSSL. A legacy provider built as
  # a module sits at a build-time path, loads on the build runner, and warns on
  # every start anywhere else, so this only proves anything on a clean host.
  run asadm --version
  [ "$status" -eq 0 ]
  [[ "$output" != *"legacy provider failed to load"* ]]
}

@test "can run asinfo" {
  run asinfo --help
  [ "$status" -eq 0 ]
}

@test "asinfo reports the version from the VERSION file" {
  local expected
  expected="$(expected_version "$VERSION_FILE")"

  run asinfo --version
  [ "$status" -eq 0 ]
  echo "expected (from $expected):"
  expected_version_lines "$expected"
  echo "reported:"
  echo "$output"
  assert_version_output "$output" "$expected"
}

@test "asadm ships no OpenSSL of its own on Linux" {
  [ "$(uname)" = Linux ] || skip "macOS has no host OpenSSL to load"

  run bundled_openssl "$(installed_bundle)"
  [ "$status" -eq 0 ]
  echo "bundled OpenSSL: $output"
  [ -z "$output" ]
}

@test "the package declares the OpenSSL its bundle links against" {
  [ "$(uname)" = Linux ] || skip "the macOS package bundles its own OpenSSL"
  [ -n "$(installed_package_kind)" ] || skip "asadm was not installed from an rpm or a deb"
  [ -n "${ASADM_DISTRO:-}" ] || skip "ASADM_DISTRO is not set"

  local expected
  expected="$(expected_openssl_depends "$REPO_ROOT" "$ASADM_DISTRO")"
  run installed_openssl_depends
  echo "expected: $expected"
  echo "declared: $output"
  [ "$output" = "$expected" ]

  [ "$(installed_package_kind)" = rpm ] || return 0
  command -v objdump >/dev/null || {
    echo "objdump (binutils) is needed to read the OpenSSL symbol versions the bundle imports"
    return 1
  }
  local needed declared
  needed="$(highest_openssl3_minor "$(installed_bundle)")"
  declared="$(sed -nE 's/^openssl-libs >= 1:3\.([0-9]+).*/\1/p' <<< "$output")"
  echo "the bundle imports OPENSSL_3.$needed symbols"
  [ "${declared:-0}" -ge "$needed" ]
}

# Fails rather than skips on el9, el10 and amzn2023, which have a FIPS provider.
require_host_fips_mode() {
  case "${ASADM_DISTRO:-}" in
    el9 | el10 | amzn2023) ;;
    *) skip "no FIPS provider to test on ${ASADM_DISTRO:-this host} (Ubuntu needs Ubuntu Pro)" ;;
  esac
  host_enforces_fips_mode || {
    echo "the host OpenSSL does not enforce FIPS mode under OPENSSL_FORCE_FIPS_MODE=1"
    return 1
  }
}

@test "the rpm's files verify when the host's OpenSSL is in FIPS mode" {
  require_host_fips_mode
  [ "$(installed_package_kind)" = rpm ] || skip "asadm was not installed from an rpm"

  # rpm -V checks the same file digests an install does; MD5 fails both.
  run rpm_files_failing_fips_verify
  echo "$output"
  [ -z "$output" ]
}

@test "asadm and asinfo start when the host's OpenSSL is in FIPS mode" {
  require_host_fips_mode
  local expected
  expected="$(expected_version "$VERSION_FILE")"

  for tool in asadm asinfo; do
    run env OPENSSL_FORCE_FIPS_MODE=1 "$tool" --version
    echo "$tool: $output"
    [ "$status" -eq 0 ]
    assert_version_output "$output" "$expected"
  done
}

@test "asinfo runs asadm when the host's OpenSSL is in FIPS mode" {
  require_host_fips_mode

  # No cluster listens here, so asadm's connection error is the expected end.
  run env OPENSSL_FORCE_FIPS_MODE=1 asinfo -h 127.0.0.1:3000 -v build
  echo "$output"
  [[ "$output" != *Traceback* ]]
  [ "$status" -eq 0 ] || [[ "$output" == *"Not able to connect any cluster"* ]]
}

@test "the log analyzer's MD5 works when the host's OpenSSL is in FIPS mode" {
  require_host_fips_mode
  write_ticker_log "$BATS_TEST_TMPDIR/logs"

  run env OPENSSL_FORCE_FIPS_MODE=1 asadm -l -f "$BATS_TEST_TMPDIR/logs" -e 'grep -s cluster-size -u'
  echo "$output"
  [ "$status" -eq 0 ]
  [ "$(grep -c 'cluster-size 1' <<< "$output")" -eq 1 ]
}

@test "asadm's TLS refuses a cipher FIPS does not approve when the host OpenSSL is in FIPS mode" {
  require_host_fips_mode

  local chacha=(-h 127.0.0.1:localhost:3000 --tls-enable --tls-protocols TLSv1.2
    --tls-cipher-suite ECDHE-RSA-CHACHA20-POLY1305 -e info)

  run env OPENSSL_FORCE_FIPS_MODE=1 asadm "${chacha[@]}"
  echo "$output"
  [ "$status" -ne 0 ]
  [[ "$output" == *"no cipher match"* ]]

  # Without FIPS mode the same arguments get as far as connecting.
  run asadm "${chacha[@]}"
  echo "$output"
  [[ "$output" != *"no cipher match"* ]]
  [[ "$output" != *Traceback* ]]
  [ "$status" -eq 0 ] || [[ "$output" == *"Not able to connect any cluster"* ]]
}
