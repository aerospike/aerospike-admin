#!/usr/bin/env bats
#
# Failure-path tests for build_package.sh's assert_system_openssl. objdump and
# readelf are stubbed on PATH and the bundle is a few empty files, so these run
# on every pull request instead of only after a full package build.

setup() {
  REPO_ROOT="$(cd "$BATS_TEST_DIRNAME/../../.." && pwd)"
  GIT_DIR="$BATS_TEST_TMPDIR/repo"
  BUNDLE="$GIT_DIR/build/bin/asadm"
  STUB_DIR="$BATS_TEST_TMPDIR/bin"
  mkdir -p "$STUB_DIR" "$GIT_DIR/.github/bin" "$GIT_DIR/pkg" \
    "$BUNDLE/_internal/cryptography/hazmat/bindings"
  cp "$REPO_ROOT/.github/bin/openssl_floor.sh" "$GIT_DIR/.github/bin/"
  cp "$REPO_ROOT/pkg/Makefile" "$GIT_DIR/pkg/"
  : >"$BUNDLE/_internal/cryptography/hazmat/bindings/_rust.abi3.so"
  : >"$BUNDLE/_internal/libffi.so.8"

  cat >"$STUB_DIR/objdump" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "${STUB_OBJDUMP_OUT:-}"
STUB
  cat >"$STUB_DIR/readelf" <<'STUB'
#!/usr/bin/env bash
echo ' 0x0000000000000001 (NEEDED)             Shared library: [libcrypto.so.3]'
STUB
  chmod +x "$STUB_DIR/objdump" "$STUB_DIR/readelf"
  PATH="$STUB_DIR:$PATH"

  # shellcheck source=.github/bin/build_package.sh
  source "$REPO_ROOT/.github/bin/build_package.sh"
  builds_cryptography_from_source() { [[ "$1" != el8 ]]; }
}

# imports <minor>: objdump -T output for one OPENSSL_3.<minor>.0 symbol.
imports() {
  export STUB_OBJDUMP_OUT="0000000000000000      DF *UND*  0000000000000000 (OPENSSL_3.$1.0) EVP_MD_CTX_get_size_ex"
}

@test "a bundle within the distro's floor passes" {
  imports 0
  ENV_DISTRO=amzn2023 run assert_system_openssl
  [ "$status" -eq 0 ]
  [[ "$output" == *"asadm loads the host's OpenSSL"* ]]
  imports 2
  ENV_DISTRO=el9 run assert_system_openssl
  [ "$status" -eq 0 ]
}

@test "a bundle importing symbols above the floor fails and names the floor" {
  imports 2
  ENV_DISTRO=amzn2023 run assert_system_openssl
  [ "$status" -eq 1 ]
  [[ "$output" == *"needs OpenSSL symbols above 3.0 (OPENSSL_3.2"* ]]
  [[ "$output" == *"OPENSSL_FLOOR_amzn2023"* ]]
  imports 5
  ENV_DISTRO=el9 run assert_system_openssl
  [ "$status" -eq 1 ]
  [[ "$output" == *"OPENSSL_3.5"* ]]
}

@test "an rpm distro with no floor fails instead of shipping a bare openssl-libs" {
  imports 0
  ENV_DISTRO=el11 run assert_system_openssl
  [ "$status" -ne 0 ]
  [[ "$output" == *"OPENSSL_FLOOR_el11 missing or malformed"* ]]
}

@test "a distro that keeps the cryptography wheel skips the floor check" {
  imports 5
  ENV_DISTRO=el8 run assert_system_openssl
  [ "$status" -eq 0 ]
}

@test "a bundled OpenSSL fails, under a renamed file too" {
  imports 0
  : >"$BUNDLE/_internal/libcrypto-1a2b3c4d.so.3"
  ENV_DISTRO=amzn2023 run assert_system_openssl
  [ "$status" -eq 1 ]
  [[ "$output" == *"ships its own OpenSSL"*"libcrypto-1a2b3c4d.so.3"* ]]
}
