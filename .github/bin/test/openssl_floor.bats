#!/usr/bin/env bats
#
# Table test for openssl_floor.sh, the single read of each distro's OpenSSL
# floor behind the rpm's openssl-libs requirement, assert_system_openssl and
# hold_el_openssl.sh.

setup() {
  OPENSSL_FLOOR_SH="$(cd "$BATS_TEST_DIRNAME/.." && pwd)/openssl_floor.sh"
  REPO_ROOT="$(cd "$BATS_TEST_DIRNAME/../../.." && pwd)"
  MAKEFILE="$BATS_TEST_TMPDIR/Makefile"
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

@test "the repo's pkg/Makefile has a well-formed floor for every rpm distro that declares one" {
  local distro
  for distro in el9 el10 amzn2023; do
    run "$OPENSSL_FLOOR_SH" "$distro"
    [ "$status" -eq 0 ]
    [[ "$output" =~ ^3\.[0-9]+\.[0-9]+$ ]]
  done
}

# rpm_openssl_depends <distro>: RPM_OPENSSL_DEPENDS as pkg/Makefile expands it.
# A second -f, not --eval, which macOS's GNU Make 3.81 lacks.
rpm_openssl_depends() {
  printf 'print-rpm-openssl-depends:\n\t@echo "$(RPM_OPENSSL_DEPENDS)"\n' >"$BATS_TEST_TMPDIR/print.mk"
  make -s --no-print-directory -C "$REPO_ROOT/pkg" -f Makefile -f "$BATS_TEST_TMPDIR/print.mk" \
    BUILD_DISTRO="$1" print-rpm-openssl-depends
}

@test "the rpm requires each distro's floor, and plain openssl-libs elsewhere" {
  local distro
  for distro in el9 el10 amzn2023; do
    run rpm_openssl_depends "$distro"
    [ "$status" -eq 0 ]
    [ "$output" = "openssl-libs >= 1:$("$OPENSSL_FLOOR_SH" "$distro")" ]
  done
  run rpm_openssl_depends el8
  [ "$status" -eq 0 ]
  [ "$output" = "openssl-libs" ]
}
