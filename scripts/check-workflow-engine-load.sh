#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

mode="public"
wfctl_version=""
wfctl_bin=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      mode="${2:?missing --mode value}"
      shift 2
      ;;
    --wfctl-version)
      wfctl_version="${2:?missing --wfctl-version value}"
      shift 2
      ;;
    --wfctl-bin)
      wfctl_bin="${2:?missing --wfctl-bin value}"
      shift 2
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$wfctl_version" ]]; then
  echo "--wfctl-version is required" >&2
  exit 2
fi

case "$mode" in
  public|local) ;;
  *) echo "--mode must be public or local" >&2; exit 2 ;;
esac

if [[ "$mode" == "public" ]]; then
  if [[ -n "${WORKFLOW_REPO:-}" ]]; then
    echo "public mode must not use WORKFLOW_REPO" >&2
    exit 1
  fi
  # setup-wfctl verifies the released binary's checksum and installs it in
  # the explicit runner-local PATH directory. Never substitute a source build
  # or an unrelated PATH binary for that verified installation.
  if [[ -z "$wfctl_bin" || "$(command -v wfctl || true)" != "$wfctl_bin" ]]; then
    echo "public mode requires the verified setup-wfctl PATH binary via --wfctl-bin" >&2
    exit 1
  fi
elif [[ -z "$wfctl_bin" ]]; then
  wfctl_bin="$(command -v wfctl || true)"
fi

if [[ "$wfctl_bin" != /* || ! -f "$wfctl_bin" || ! -x "$wfctl_bin" || -L "$wfctl_bin" ]]; then
  echo "wfctl must be an absolute, executable regular file (not a symlink)" >&2
  exit 1
fi
if ! actual_version="$(WFCTL_NO_UPDATE_CHECK=1 "$wfctl_bin" version 2>&1)" || [[ "$actual_version" != "$wfctl_version" ]]; then
  echo "wfctl version does not match --wfctl-version" >&2
  exit 1
fi

GOWORK=off go test ./protocol -run 'NetworkAuditStaticMessageContractMetadata' -count=1
WFCTL_NO_UPDATE_CHECK=1 "$wfctl_bin" plugin validate-contract --require-contract-kind message .
