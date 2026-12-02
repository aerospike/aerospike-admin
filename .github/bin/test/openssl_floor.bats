#!/usr/bin/env bats
#
# Table test for openssl_floor.sh, which reads OPENSSL_FLOOR_<distro> from
# pkg/Makefile for assert_system_openssl, hold_el_openssl.sh and the amzn2023
# legs, and checks that the package dependencies make expands name the same
# floors. `rpm` is stubbed on PATH for -check.

setup() {
  OPENSSL_FLOOR_SH="$(cd "$BATS_TEST_DIRNAME/.." && pwd)/openssl_floor.sh"
  REPO_ROOT="$(cd "$BATS_TEST_DIRNAME/../../.." && pwd)"
  MAKEFILE="$BATS_TEST_TMPDIR/Makefile"
  STUB_DIR="$BATS_TEST_TMPDIR/bin"
  mkdir -p "$STUB_DIR"
  cat >"$STUB_DIR/rpm" <<'STUB'
#!/usr/bin/env bash
printf '%s' "$STUB_OPENSSL_LIBS_VERSION"
STUB
  chmod +x "$STUB_DIR/rpm"
}

# floor_distros: the distros the repo's pkg/Makefile declares a floor for.
floor_distros() {
  sed -n 's/^OPENSSL_FLOOR_\([a-z0-9]*\)[[:space:]]*=.*/\1/p' "$REPO_ROOT/pkg/Makefile"
}

# check_host <makefile contents> <distro> <installed openssl-libs version>
check_host() {
  printf '%s\n' "$1" >"$MAKEFILE"
  STUB_OPENSSL_LIBS_VERSION="$3" PATH="$STUB_DIR:$PATH" run "$OPENSSL_FLOOR_SH" -check "$2" "$MAKEFILE"
}

# assert_floor <makefile contents> <distro> <expected full> <expected minor>
assert_floor() {
  printf '%s\n' "$1" >"$MAKEFILE"
  run "$OPENSSL_FLOOR_SH" "$2" "$MAKEFILE"
  [ "$status" -eq 0 ]
  [ "$output" = "$3" ]
  run "$OPENSSL_FLOOR_SH" -minor "$2" "$MAKEFILE"
  [ "$status" -eq 0 ]
  [ "$output" = "$4" ]
}

# assert_malformed <makefile contents> <distro>
assert_malformed() {
  printf '%s\n' "$1" >"$MAKEFILE"
  run "$OPENSSL_FLOOR_SH" "$2" "$MAKEFILE"
  [ "$status" -eq 1 ]
  [[ "$output" == *"OPENSSL_FLOOR_$2 missing or malformed"* ]]
}

@test "a floor is read back exactly, with its minor" {
  assert_floor "OPENSSL_FLOOR_el9 = 3.2.2" el9 "3.2.2" "2"
  assert_floor "OPENSSL_FLOOR_amzn2023=3.10.1" amzn2023 "3.10.1" "10"
}

@test "each distro reads its own floor" {
  local makefile=$'OPENSSL_FLOOR_el9 = 3.2.2\nOPENSSL_FLOOR_el10 = 3.5.1\nOPENSSL_FLOOR_amzn2023 = 3.0.8'
  assert_floor "$makefile" el9 "3.2.2" "2"
  assert_floor "$makefile" el10 "3.5.1" "5"
  assert_floor "$makefile" amzn2023 "3.0.8" "0"
}

@test "a missing, empty or malformed floor fails" {
  assert_malformed "ARCH = arm64" el9
  assert_malformed "OPENSSL_FLOOR_el10 = 3.2.2" el9
  assert_malformed "OPENSSL_FLOOR_el9 = 3.2.2" el
  assert_malformed "OPENSSL_FLOOR_el9 =" el9
  assert_malformed "OPENSSL_FLOOR_el9 = 3.2" el9
  assert_malformed "OPENSSL_FLOOR_el9 = 3.2.2 # comment" el9
  assert_malformed "OPENSSL_FLOOR_el9 := 3.2.2" el9
  assert_malformed $'OPENSSL_FLOOR_el9 = 3.2.2\r' el9
}

@test "a missing or unsafe distro is a usage error" {
  printf 'OPENSSL_FLOOR_el9 = 3.2.2\n' >"$MAKEFILE"
  run "$OPENSSL_FLOOR_SH"
  [ "$status" -eq 1 ]
  [[ "$output" == usage:* ]]
  run "$OPENSSL_FLOOR_SH" -minor
  [ "$status" -eq 1 ]
  [[ "$output" == usage:* ]]
  run "$OPENSSL_FLOOR_SH" 'el9/' "$MAKEFILE"
  [ "$status" -eq 1 ]
  [[ "$output" == usage:* ]]
}

@test "-check passes for the floor's line at or above the floor" {
  check_host "OPENSSL_FLOOR_el9 = 3.2.2" el9 3.2.2
  [ "$status" -eq 0 ]
  [ -z "$output" ]
  check_host "OPENSSL_FLOOR_amzn2023 = 3.0.8" amzn2023 3.0.10
  [ "$status" -eq 0 ]
}

@test "-check fails above the floor's line, below the floor, or without a floor" {
  check_host "OPENSSL_FLOOR_amzn2023 = 3.0.8" amzn2023 3.2.2
  [ "$status" -eq 1 ]
  [[ "$output" == *"openssl-libs 3.2.2 is not on the 3.0 line at or above 3.0.8"* ]]
  check_host "OPENSSL_FLOOR_el9 = 3.2.2" el9 3.2.1
  [ "$status" -eq 1 ]
  check_host "OPENSSL_FLOOR_el9 = 3.2.2" el9 3.0.7
  [ "$status" -eq 1 ]
  check_host "OPENSSL_FLOOR_el9 = 3.2.2" el10 3.2.2
  [ "$status" -eq 1 ]
  [[ "$output" == *"OPENSSL_FLOOR_el10 missing or malformed"* ]]
}

@test "the repo's pkg/Makefile has a well-formed floor for every distro that declares one" {
  local distro distros
  distros="$(floor_distros)"
  [ -n "$distros" ]
  for distro in $distros; do
    run "$OPENSSL_FLOOR_SH" "$distro"
    [ "$status" -eq 0 ]
    [[ "$output" =~ ^3\.[0-9]+\.[0-9]+$ ]]
  done
}

# openssl_depends <RPM|DEB> <distro>: <kind>_OPENSSL_DEPENDS as pkg/Makefile
# expands it. A second -f, not --eval, which macOS's GNU Make 3.81 lacks.
openssl_depends() {
  printf 'print-openssl-depends:\n\t@echo "$(%s_OPENSSL_DEPENDS)"\n' "$1" >"$BATS_TEST_TMPDIR/print.mk"
  make -s --no-print-directory -C "$REPO_ROOT/pkg" -f Makefile -f "$BATS_TEST_TMPDIR/print.mk" \
    BUILD_DISTRO="$2" print-openssl-depends
}

rpm_openssl_depends() {
  openssl_depends RPM "$1"
}

@test "the rpm requires each distro's floor, and plain openssl-libs elsewhere" {
  local distro
  for distro in $(floor_distros); do
    run rpm_openssl_depends "$distro"
    [ "$status" -eq 0 ]
    [ "$output" = "openssl-libs >= 1:$("$OPENSSL_FLOOR_SH" "$distro")" ]
  done
  run rpm_openssl_depends el8
  [ "$status" -eq 0 ]
  [ "$output" = "openssl-libs" ]
}

@test "the deb depends on libssl3, and on libssl1.1 for focal" {
  run openssl_depends DEB ubuntu24.04
  [ "$status" -eq 0 ]
  [ "$output" = "libssl3 | libssl3t64" ]
  run openssl_depends DEB ubuntu20.04
  [ "$status" -eq 0 ]
  [ "$output" = "libssl1.1" ]
}

@test "the package recipes pass those dependencies to fpm" {
  grep -qF -- '--depends "$(DEB_OPENSSL_DEPENDS)"' "$REPO_ROOT/pkg/Makefile"
  grep -qF -- '--depends "$(RPM_OPENSSL_DEPENDS)"' "$REPO_ROOT/pkg/Makefile"
}
