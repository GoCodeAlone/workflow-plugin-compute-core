#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
script="$PWD/check-workflow-engine-load.sh"
root="$(mktemp -d)"
trap 'rm -rf -- "$root"' EXIT
mkdir -p "$root/verified" "$root/shadow" "$root/empty"
export LOG="$root/calls" PATH_BASE="$PATH"
unset WORKFLOW_REPO
cat > "$root/verified/wfctl" <<'STUB'
#!/usr/bin/env bash
printf 'wfctl %s\n' "$*" >> "$LOG"
if [[ "${WFCTL_NO_UPDATE_CHECK:-}" != 1 ]]; then
  printf 'update notice: a newer wfctl version is available\n' >&2
  [[ "$*" == version ]] || exit 98
fi
if [[ "$*" == version ]]; then
  printf '%s\n' "${TEST_WFCTL_VERSION:-v0.95.1}" >&2
  exit "${TEST_WFCTL_VERSION_EXIT:-0}"
fi
[[ "$*" == 'plugin validate-contract --require-contract-kind message .' ]]
exit "${TEST_CONTRACT_EXIT:-0}"
STUB
cat > "$root/empty/go" <<'STUB'
#!/usr/bin/env bash
printf 'go %s\n' "$*" >> "$LOG"
[[ "${GOWORK:-}" == off && "$*" == 'test ./protocol -run NetworkAuditStaticMessageContractMetadata -count=1' ]]
exit "${TEST_METADATA_EXIT:-0}"
STUB
cat > "$root/shadow/wfctl" <<'STUB'
#!/usr/bin/env bash
printf 'shadow %s\n' "$*" >> "$LOG"
exit 99
STUB
chmod +x "$root/verified/wfctl" "$root/empty/go" "$root/shadow/wfctl"
ln -s "$root/verified/wfctl" "$root/empty/wfctl-link"
export PATH="$root/verified:$root/empty:$PATH_BASE"
version='wfctl version'
metadata='go test ./protocol -run NetworkAuditStaticMessageContractMetadata -count=1'
contract='wfctl plugin validate-contract --require-contract-kind message .'
exact="$version"$'\n'"$metadata"$'\n'"$contract"
check() {
  local name="$1" want="$2" calls="$3" rc=0
  shift 3
  : > "$LOG"
  "$@" > "$root/output" 2>&1 || rc=$?
  if { [[ "$want" == pass ]] && ((rc != 0)); } || { [[ "$want" == fail ]] && ((rc == 0)); } || [[ "$(cat "$LOG")" != "$calls" ]]; then
    printf '%s unexpected exit=%s calls:\n' "$name" "$rc" >&2
    cat "$LOG" "$root/output" >&2
    exit 1
  fi
  printf 'PASS %s\n' "$name"
}
public=("$script" --mode public --wfctl-version v0.95.1 --wfctl-bin "$root/verified/wfctl")
check public-exact pass "$exact" "${public[@]}"
check local-path pass "$exact" "$script" --mode local --wfctl-version v0.95.1
check local-explicit pass "$exact" "$script" --mode local --wfctl-version v0.95.1 --wfctl-bin "$root/verified/wfctl"
check public-no-explicit fail '' "$script" --mode public --wfctl-version v0.95.1
check public-shadow fail '' env PATH="$root/shadow:$PATH" "${public[@]}"
check public-absent fail '' "$script" --mode public --wfctl-version v0.95.1 --wfctl-bin "$root/missing/wfctl"
check public-local-repo fail '' env WORKFLOW_REPO=/fixture "${public[@]}"
check public-version-mismatch fail "$version" env TEST_WFCTL_VERSION=v0.95.2 "${public[@]}"
check public-version-command-failed fail "$version" env TEST_WFCTL_VERSION_EXIT=7 "${public[@]}"
check local-symlink fail '' "$script" --mode local --wfctl-version v0.95.1 --wfctl-bin "$root/empty/wfctl-link"
check invalid-mode fail '' "$script" --mode unknown --wfctl-version v0.95.1
check metadata-failure fail "$version"$'\n'"$metadata" env TEST_METADATA_EXIT=7 "${public[@]}"
check contract-failure fail "$exact" env TEST_CONTRACT_EXIT=7 "${public[@]}"
