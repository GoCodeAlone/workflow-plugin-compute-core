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
