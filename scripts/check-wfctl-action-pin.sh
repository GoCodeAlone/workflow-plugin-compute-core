#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

wfctl_version=""
workflows=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --workflow)
      workflows+=("${2:?missing --workflow value}")
      shift 2
      ;;
    --wfctl-version)
      wfctl_version="${2:?missing --wfctl-version value}"
      shift 2
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$wfctl_version" || "${#workflows[@]}" -eq 0 ]]; then
  echo "--workflow and --wfctl-version are required" >&2
  exit 2
fi

# Only the independently reviewed source containing the cache opt-out is
# qualified here. A future action upgrade must update this pin deliberately.
action_sha=2e0915cc52dc050bd004dd2116ee151f5c243de7
release_sha=0cfe81a03163171e69791b9d52ef2836e274d9e0e713f9c476bd295b02834b1c

for workflow in "${workflows[@]}"; do
  if ! [[ -f "$workflow" ]]; then
    echo "$workflow: workflow file not found" >&2
    exit 1
  fi
  # Deliberately restrict these three workflow files to their reviewed
  # plain-key, block-step YAML subset. This is not a general YAML parser.
  # Refuse new structural forms rather than overlooking a second action
  # encoded with quoted/escaped keys, flow mappings, anchors, or aliases.
  # actionlint separately validates the complete workflow.
  if ! awk '
    function refuse() { bad=1 }
    /^[ ]*($|#)/ { next }
    {
      if ($0 ~ /[\t\r]/) { refuse(); next }
      line=$0
      sub(/^[ ]*/, "", line)
      indent=length($0)-length(line)
      if (literal && indent > 8) next
      literal=0
      if (indent % 2 != 0) { refuse(); next }
      if (in_steps && indent <= 4) { in_steps=0; step_seen=0; in_with=0 }
      if (indent == 4 && line == "steps:") { in_steps=1; step_seen=0; next }
      sequence=(line ~ /^- /)
      if (sequence) {
        sub(/^- /, "", line)
        # The only nonmapping sequence in the current workflow subset.
        if (!in_steps && indent == 6 && line == "\047v*\047") next
        if (!in_steps || indent != 6) { refuse(); next }
        step_seen=1; in_with=with_seen=0
        for (input_key in input_keys) delete input_keys[input_key]
      }
      if (line !~ /^[A-Za-z_][A-Za-z0-9_-]*:([ ]|$)/) { refuse(); next }
      key=line; sub(/:.*/, "", key)
      value=line; sub(/^[A-Za-z_][A-Za-z0-9_-]*:[ ]*/, "", value)
      # Step inputs are case-insensitive in the Actions runner. Refuse
      # every duplicate within a step input mapping, not just our current
      # security-sensitive fields. A second with section is also invalid.
      if (in_steps && step_seen && !sequence && indent == 8) {
        in_with=0
        if (tolower(key) == "with") {
          if (key != "with" || value != "" || ++with_seen != 1) refuse()
          in_with=1
        }
      }
      if (in_with && indent > 8) {
        if (indent != 10 || sequence || ++input_keys[tolower(key)] != 1) refuse()
      }
      # Structural flow collections, alias/anchor/tag and folded/explicit
      # block scalars are outside this deliberately narrow subset.
      if (value ~ /^[{\[&*!>|]/) {
        if (key == "branches" && value == "[main]") next
        if (key == "run" && value == "|" && in_steps && step_seen &&
            ((sequence && indent == 6) || (!sequence && indent == 8))) {
          literal=1; next
        }
        refuse(); next
      }
      # Only the simple quoted scalar values actually used here. In
      # particular no escaped/quoted action references or multiline keys.
      if (value ~ /^["\047]/ &&
          !((key == "use-cache" && value == "\047false\047") ||
            (key == "version" && value == "\047~> v2\047"))) {
        refuse(); next
      }
      if (key == "uses") {
        if (!in_steps || !step_seen ||
            !((sequence && indent == 6) || (!sequence && indent == 8)) ||
            value !~ /^[A-Za-z0-9_.\/-]+@[A-Za-z0-9_.\/-]+([ ]+#.*)?$/) {
          refuse(); next
        }
      }
    }
    END { if (bad) exit 1 }
  ' "$workflow"; then
    echo "$workflow: unsupported workflow YAML shape; review and update the pin checker before using it" >&2
    exit 1
  fi
  # Check the exact installer step, not unrelated keys elsewhere in YAML.
  # actionlint separately checks the overall workflow syntax.
  if ! awk -v pin="$action_sha" -v version="$wfctl_version" -v digest="$release_sha" \
    -v cache="          use-cache: 'false'" '
    function finish() {
      if (step) {
        if (withs != 1 || caches != 1) bad=1
        if (step == "wfctl" &&
            (versions != 1 || digests != 1 || version_mode != digest_mode ||
             (version_mode == "dispatch" && !dispatch_input))) bad=1
        step=""; in_with=withs=caches=versions=digests=0; version_mode=digest_mode=""
      }
    }
    /^      - / { finish() }
    tolower($0) ~ /^(      - |        )uses:[ ]*gocodealone\/setup-wfctl@/ {
      count++
      expected="      - uses: GoCodeAlone/setup-wfctl@" pin
      if ($0 != expected && $0 != expected " # v1.3.0") bad=1
      step="wfctl"
    }
    tolower($0) ~ /^(      - |        )uses:[ ]*actions\/setup-go@/ {
      go_count++
      step="go"
    }
    step && /^        [A-Za-z_][A-Za-z0-9_-]*:/ {
      in_with=0
      if ($0 == "        with:") { withs++; in_with=1 }
    }
    step == "go" && tolower($0) ~ /^[[:space:]]*cache:/ {
      caches++; if (!in_with || $0 != "          cache: false") bad=1
    }
    step == "wfctl" && tolower($0) ~ /^[[:space:]]*use-cache:/ {
      caches++; if (!in_with || $0 != cache) bad=1
    }
    step == "wfctl" && tolower($0) ~ /^[[:space:]]*version:/ {
      versions++
      if (!in_with) bad=1
      if ($0 == "          version: " version) version_mode="static"
      else if ($0 == "          version: ${{ inputs.wfctl_version }}") version_mode="dispatch"
      else bad=1
    }
    step == "wfctl" && tolower($0) ~ /^[[:space:]]*expected-sha256:/ {
      digests++
      if (!in_with) bad=1
      if ($0 == "          expected-sha256: " digest ||
          $0 == "          expected-sha256: " digest " # linux-amd64") digest_mode="static"
      else if ($0 == "          expected-sha256: ${{ inputs.wfctl_sha256 }}") digest_mode="dispatch"
      else bad=1
    }
    /^      wfctl_version:/ { dispatch_input=1 }
    END {
      finish()
      if (bad || count != 1 || go_count < 1) exit 1
    }
  ' "$workflow"; then
    echo "$workflow: require reviewed setup-wfctl commit with matching version/digest and explicit with.use-cache=false; setup-go must have with.cache=false" >&2
    exit 1
  fi
done
