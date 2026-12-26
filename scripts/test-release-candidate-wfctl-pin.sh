#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
workflow=.github/workflows/release-candidate.yml
current_sha=0cfe81a03163171e69791b9d52ef2836e274d9e0e713f9c476bd295b02834b1c
# Extract the actual trusted pre-checkout workflow step, not a copy of its
# condition. It must precede checkout and the only installer invocation.
guard=$(awk '
  /^      - name: Require independent wfctl digest$/ {seen=1; next}
  seen && /^      - / {exit}
  seen && /^        run: \|$/ {run=1; next}
  run {sub(/^          /, ""); print}
' "$workflow")
[[ -n "$guard" ]]
for file in .github/workflows/ci.yml .github/workflows/release.yml; do
  grep -Fq "expected-sha256: $current_sha" "$file"
done
grep -Fq "default: $current_sha" "$workflow"
# shellcheck disable=SC2016 # Literal GitHub Actions expression, not shell expansion.
grep -Fq 'expected-sha256: ${{ inputs.wfctl_sha256 }}' "$workflow"
guard_line=$(grep -nF 'name: Require independent wfctl digest' "$workflow" | cut -d: -f1)
checkout_line=$(grep -nF 'uses: actions/checkout@' "$workflow" | cut -d: -f1)
installer_line=$(grep -nF 'uses: GoCodeAlone/setup-wfctl@' "$workflow" | cut -d: -f1)
((guard_line < checkout_line && checkout_line < installer_line))
check() {
  local label="$1" expected="$2" version="$3" digest="$4" rc=0
  WFCTL_VERSION="$version" WFCTL_SHA256="$digest" bash -c "$guard" >/dev/null 2>&1 || rc=$?
  if { [[ "$expected" == pass ]] && ((rc != 0)); } || { [[ "$expected" == fail ]] && ((rc == 0)); }; then
    printf '%s unexpected exit=%s\n' "$label" "$rc" >&2; exit 1
  fi
  printf 'PASS %s\n' "$label"
}
# The alternate value is the independently reviewed v0.93.0 Linux amd64
# published checksum. This verifies input routing, not an alternate binary run.
alt_sha=971e17258da0372d293323fb0bd33148c6ea3a0d4901269238cd9a4bb0b01eae
check default pass v0.95.1 "$current_sha"
check alternate pass v0.93.0 "$alt_sha"
check alternate-default fail v0.93.0 "$current_sha"
check current-wrong fail v0.95.1 "$alt_sha"
check missing fail v0.95.1 ''
check malformed fail v0.93.0 deadbeef
check uppercase fail v0.93.0 "${alt_sha^^}"
check no-version fail '' "$alt_sha"
check latest fail latest "$alt_sha"

# Release candidate authorization is independently checked before checkout,
# and its actual checked-out commit is verified before every repository step.
extract_step() {
  awk -v step="$1" '
    $0 == "      - name: " step {seen=1; next}
    seen && /^      - / {exit}
    seen && /^        run: \|$/ {run=1; next}
    run {sub(/^          /, ""); print}
  ' "$workflow"
}
candidate_guard=$(extract_step 'Require exact main candidate')
head_guard=$(extract_step 'Verify exact candidate checkout')
[[ -n "$candidate_guard" && -n "$head_guard" ]] || { echo 'missing actual candidate authorization or checkout verification' >&2; exit 1; }
candidate_line=$(grep -nF 'name: Require exact main candidate' "$workflow" | cut -d: -f1)
head_line=$(grep -nF 'name: Verify exact candidate checkout' "$workflow" | cut -d: -f1)
setup_line=$(grep -nF 'uses: actions/setup-go@' "$workflow" | cut -d: -f1)
((candidate_line < checkout_line && checkout_line < head_line && head_line < setup_line && setup_line < installer_line))
# shellcheck disable=SC2016 # Literal GitHub Actions expression.
grep -Fxq '          CANDIDATE_REF: ${{ inputs.candidate_ref }}' "$workflow"
# shellcheck disable=SC2016 # Literal GitHub Actions expression.
grep -Fxq '          ref: ${{ github.sha }}' "$workflow"
grep -Fxq '          persist-credentials: false' "$workflow"
# shellcheck disable=SC2016 # Literal GitHub Actions expression.
if grep -Fq 'ref: ${{ inputs.candidate_ref }}' "$workflow"; then
  echo 'dispatch input checkout is forbidden' >&2; exit 1
fi
check_candidate() {
  local label="$1" expected="$2" ref="$3" event_sha="$4" candidate="$5" rc=0
  GITHUB_REF="$ref" GITHUB_SHA="$event_sha" CANDIDATE_REF="$candidate" bash -c "$candidate_guard" >/dev/null 2>&1 || rc=$?
  if { [[ "$expected" == pass ]] && ((rc != 0)); } || { [[ "$expected" == fail ]] && ((rc == 0)); }; then
    printf '%s unexpected exit=%s\n' "$label" "$rc" >&2; exit 1
  fi
  printf 'PASS %s\n' "$label"
}
event_sha=0123456789abcdef0123456789abcdef01234567
other_sha=1123456789abcdef0123456789abcdef01234567
check_candidate main-exact pass refs/heads/main "$event_sha" "$event_sha"
check_candidate feature-ref fail refs/heads/feature "$event_sha" "$event_sha"
check_candidate wrong-case-ref fail refs/heads/Main "$event_sha" "$event_sha"
check_candidate tag-ref fail refs/tags/main "$event_sha" "$event_sha"
check_candidate missing-event-sha fail refs/heads/main '' "$event_sha"
check_candidate malformed-event-sha fail refs/heads/main 'main' 'main'
check_candidate uppercase-sha fail refs/heads/main "${event_sha^^}" "${event_sha^^}"
check_candidate mismatched-sha fail refs/heads/main "$event_sha" "$other_sha"
check_candidate branch-input fail refs/heads/main "$event_sha" main
check_candidate missing-candidate fail refs/heads/main "$event_sha" ''
check_candidate injection-looking-input fail refs/heads/main "$event_sha" 'main; exit 0'
actual_head=$(git rev-parse HEAD)
GITHUB_SHA="$actual_head" bash -c "$head_guard"
printf 'PASS actual checked-out HEAD\n'
if GITHUB_SHA="$other_sha" bash -c "$head_guard"; then
  echo 'mismatched checked-out HEAD accepted' >&2; exit 1
fi
printf 'PASS mismatched checked-out HEAD rejected\n'
# Each setup-go step must explicitly disable both cache restore and save.
# Historical cache contents cannot become main qualification or release inputs.
for file in .github/workflows/ci.yml .github/workflows/release.yml "$workflow"; do
  expected=1
  [[ "$file" != .github/workflows/ci.yml ]] || expected=2
  awk -v expected="$expected" '
    function finish() { if (step && (withs != 1 || caches != 1)) bad=1; step=withs=in_with=caches=0 }
    /^      - / { finish(); if ($0 ~ /uses: actions\/setup-go@/) {step=1; count++} }
    step && /^        [A-Za-z_][A-Za-z0-9_-]*:/ {
      in_with=0
      if ($0 == "        with:") {withs++; in_with=1}
    }
    step && tolower($0) ~ /^          cache:/ {
      if (in_with && $0 == "          cache: false") caches++; else bad=1
    }
    END {finish(); if (bad || count!=expected) exit 1}
  ' "$file" || { echo "setup-go cache authority changed: $file" >&2; exit 1; }
  printf 'PASS cache disabled: %s\n' "$file"
done

# Exact approved setup-wfctl source and explicit per-step archive opt-out.
# A different immutable commit is not sufficient: the opt-out must exist and
# be applied to the same installer step in every consumer.
checker=./scripts/check-wfctl-action-pin.sh
"$checker" --workflow .github/workflows/ci.yml --workflow .github/workflows/release.yml --workflow "$workflow" --wfctl-version v0.95.1
printf 'PASS exact cache-free setup-wfctl consumer pins\n'
pin_tmp=$(mktemp -d "${TMPDIR:-/tmp}/core-wfctl-pin.XXXXXXXX")
trap 'rm -f -- "$pin_tmp/mutated.yml"; rmdir -- "$pin_tmp"' EXIT
reject_pin() {
  local label="$1"
  if "$checker" --workflow "$pin_tmp/mutated.yml" --wfctl-version v0.95.1 >/dev/null 2>&1; then
    echo "$label unexpectedly accepted" >&2; exit 1
  fi
  printf 'PASS %s rejected\n' "$label"
}
for consumer in .github/workflows/ci.yml .github/workflows/release.yml "$workflow"; do
  sed '/^          use-cache:/d' "$consumer" > "$pin_tmp/mutated.yml"
  reject_pin "missing cache opt-out: $consumer"
  sed "s/^          use-cache: 'false'/          use-cache: 'true'/" "$consumer" > "$pin_tmp/mutated.yml"
  reject_pin "enabled cache: $consumer"
  sed "s/^          use-cache: 'false'/          use-cache: 'False'/" "$consumer" > "$pin_tmp/mutated.yml"
  reject_pin "malformed cache opt-out: $consumer"
  sed "/^          use-cache: 'false'/p" "$consumer" > "$pin_tmp/mutated.yml"
  reject_pin "duplicate cache input: $consumer"
  sed 's/2e0915cc52dc050bd004dd2116ee151f5c243de7/dd1e5d6f7f99223faa871c913f9b14f9165cdbac/' "$consumer" > "$pin_tmp/mutated.yml"
  reject_pin "prior cache-capable source: $consumer"
  sed 's/2e0915cc52dc050bd004dd2116ee151f5c243de7/v1/' "$consumer" > "$pin_tmp/mutated.yml"
  reject_pin "mutable action tag: $consumer"
  sed "/^          use-cache: 'false'/d" "$consumer" > "$pin_tmp/mutated.yml"
  printf "\n      - name: Unrelated step\n        with:\n          use-cache: 'false'\n" >> "$pin_tmp/mutated.yml"
  reject_pin "unrelated step opt-out: $consumer"
  cp "$consumer" "$pin_tmp/mutated.yml"
  printf '\n      - uses: gocodealone/setup-wfctl@v1\n' >> "$pin_tmp/mutated.yml"
  reject_pin "duplicate differently cased installer: $consumer"
  sed 's@^          expected-sha256: .*@          expected-sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@' "$consumer" > "$pin_tmp/mutated.yml"
  reject_pin "wrong independent digest: $consumer"
  sed 's@^          version: .*@          version: v0.93.0@' "$consumer" > "$pin_tmp/mutated.yml"
  reject_pin "wrong release version: $consumer"
done

# This checker deliberately supports only the plain-key block YAML used by
# the three reviewed workflows; unseen YAML representations must fail closed,
# not hide a second installer from the same-step policy.
for consumer in .github/workflows/ci.yml .github/workflows/release.yml "$workflow"; do
  cp "$consumer" "$pin_tmp/mutated.yml"
  printf '\n      - "uses": GoCodeAlone/setup-wfctl@v1\n' >> "$pin_tmp/mutated.yml"
  reject_pin "quoted uses key: $consumer"
  cp "$consumer" "$pin_tmp/mutated.yml"
  printf '\n      - {uses: GoCodeAlone/setup-wfctl@v1}\n' >> "$pin_tmp/mutated.yml"
  reject_pin "flow mapping installer: $consumer"
  cp "$consumer" "$pin_tmp/mutated.yml"
  printf '\n      - name: Hidden installer\n        "uses": GoCodeAlone/setup-wfctl@v1\n' >> "$pin_tmp/mutated.yml"
  reject_pin "quoted named-step uses key: $consumer"
  cp "$consumer" "$pin_tmp/mutated.yml"
  printf '%s\n' '      - "\u0075ses": GoCodeAlone/setup-wfctl@v1' >> "$pin_tmp/mutated.yml"
  reject_pin "escaped uses key: $consumer"
  cp "$consumer" "$pin_tmp/mutated.yml"
  printf '%s\n' '      - uses: "\u0047oCodeAlone/setup-wfctl@v1"' >> "$pin_tmp/mutated.yml"
  reject_pin "escaped uses value: $consumer"
  cp "$consumer" "$pin_tmp/mutated.yml"
  printf '\n      - uses: >-\n          GoCodeAlone/setup-wfctl@v1\n' >> "$pin_tmp/mutated.yml"
  reject_pin "folded uses value: $consumer"
  cp "$consumer" "$pin_tmp/mutated.yml"
  printf '\n      - &installer {uses: GoCodeAlone/setup-wfctl@v1}\n      - *installer\n' >> "$pin_tmp/mutated.yml"
  reject_pin "anchor and alias installer: $consumer"
  cp "$consumer" "$pin_tmp/mutated.yml"
  printf '%s\n' '      - name: Literal script is not YAML' '        run: |' \
    "          cat <<'LITERAL'" '          uses: GoCodeAlone/setup-wfctl@v1' \
    '          LITERAL' >> "$pin_tmp/mutated.yml"
  "$checker" --workflow "$pin_tmp/mutated.yml" --wfctl-version v0.95.1
  printf 'PASS literal script scalar ignored: %s\n' "$consumer"
done

# GitHub runner step inputs are case-insensitive. Require the exact
# canonical spelling and reject duplicate inputs even if case differs.
for consumer in .github/workflows/ci.yml .github/workflows/release.yml "$workflow"; do
  for key in use-cache version expected-sha256 install-dir; do
    upper=$(printf '%s' "$key" | tr '[:lower:]' '[:upper:]')
    awk -v key="$key" -v upper="$upper" '
      {print}
      /^      - uses: GoCodeAlone\/setup-wfctl@/ {step=1; next}
      /^      - / {step=0}
      step && index($0,"          " key ":")==1 {print "          " upper ": true"}
    ' "$consumer" > "$pin_tmp/mutated.yml"
    reject_pin "case-insensitive duplicate $key: $consumer"
  done
  for key in use-cache version expected-sha256; do
    upper=$(printf '%s' "$key" | tr '[:lower:]' '[:upper:]')
    awk -v key="$key" -v upper="$upper" '
      /^      - uses: GoCodeAlone\/setup-wfctl@/ {step=1}
      /^      - / && $0 !~ /GoCodeAlone\/setup-wfctl@/ {step=0}
      step && index($0,"          " key ":")==1 {sub(key ":",upper ":")}
      {print}
    ' "$consumer" > "$pin_tmp/mutated.yml"
    reject_pin "noncanonical required $key: $consumer"
  done
  awk '
    {print}
    /^      - uses: actions\/setup-go@/ {step=1; next}
    /^      - / {step=0}
    step && /^          cache: false$/ {print "          CACHE: true"}
  ' "$consumer" > "$pin_tmp/mutated.yml"
  reject_pin "case-insensitive duplicate setup-go cache: $consumer"
done

# Correct-looking inputs outside the action's actual with: section are not
# action inputs and must never satisfy the opted-out requirement.
for consumer in .github/workflows/ci.yml .github/workflows/release.yml "$workflow"; do
  awk '
    /^          use-cache:/ {next}
    {print}
    /^          skip-update: true$/ {print "        env:"; print "          use-cache: \047false\047"}
  ' "$consumer" > "$pin_tmp/mutated.yml"
  reject_pin "wfctl opt-out relocated to env: $consumer"
  awk '
    /^          cache: false$/ {print "        env:"; print; next}
    {print}
  ' "$consumer" > "$pin_tmp/mutated.yml"
  reject_pin "setup-go cache relocated to env: $consumer"
  for key in version expected-sha256; do
    awk -v key="$key" '
      /^      - uses: GoCodeAlone\/setup-wfctl@/ {step=1}
      /^      - / && $0 !~ /GoCodeAlone\/setup-wfctl@/ {step=0}
      step && index($0,"          " key ":")==1 {moved=$0; next}
      {print}
      step && /^          skip-update: true$/ {print "        env:"; print moved}
    ' "$consumer" > "$pin_tmp/mutated.yml"
    reject_pin "wfctl $key relocated to env: $consumer"
  done
  awk '
    {print}
    /^      - uses: GoCodeAlone\/setup-wfctl@/ {step=1}
    /^      - / && $0 !~ /GoCodeAlone\/setup-wfctl@/ {step=0}
    step && /^          skip-update: true$/ {print "        With:"; print "          use-cache: true"}
  ' "$consumer" > "$pin_tmp/mutated.yml"
  reject_pin "duplicate noncanonical with section: $consumer"
done
