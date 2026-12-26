# workflow-plugin-compute-core

Public Workflow plugin and Go module for compute protocol and provider catalog
contracts.

Provider and workload plugins use this module for shared compute protocol data
types, provider-catalog data types, validation helpers, canonical hashing, and a
minimal task/proof HTTP client. They also declare a plugin dependency on
`workflow-plugin-compute-core` in `plugin.json`, giving Workflow a registry
dependency anchor separate from runtime execution plugins.

This is distinct from the Workflow plugin runtime contract: external plugins
still expose their runtime capabilities through Workflow's gRPC/protobuf plugin
service contracts. The provider-catalog structs in `protocol/` are the typed
declaration data that provider plugins publish and `workflow-plugin-compute`
validates.

The public contract includes task/proof/lease wire shapes, provider identity,
org/pool scoping, access visibility, supported workload and network modes,
runtime profiles, operation schemas, artifact declarations, residue policy, and
upstream client conformance evidence. Runtime plugins can also report concrete
execution backends through `protocol.RuntimeBackendReport`; control planes can
derive supported executor providers and provider capability reports from those
backend reports. Workflow applications should treat these declarations as the
portable provider-facing base contract.

Managed runtime bundles use `protocol.ManagedRuntimeBundleDescriptor`. The
descriptor is only contract metadata: artifact signing, download, installation,
doctor, and real conformance execution belong in runtime plugins such as
`workflow-plugin-compute-container`. A `RuntimeBackendReport` with
`install_burden: "bundled"` can only validate as `supported` when it includes a
valid signed, updateable, scoped bundle descriptor. Degraded or unsupported
reports may omit the bundle and must continue to avoid executor advertisements.

Marketplace operations use the settlement hold, payout holdback request,
operator policy, trust-root rotation, operations policy, suspension,
reputation, and abuse-case contracts in `protocol/`. These are portable data
contracts and validators only. Admission, authorization, ledger mutation, payout
dispatch, audit persistence, dashboards, and operator workflows remain owned by
the assembling control-plane application.

The task/proof client covers submission and read-only observation:

- `SubmitTask`
- `ListTasks`
- `ListTasksWithSummary`
- `TaskSnapshot`
- `ListProofs`
- `ListProofsWithSummary`
- `FindProof`

### HTTP client response custody and upgrade guidance

The client accepts responses only from the configured endpoint: redirects now
return a non-success status without following them, including same-origin
redirects. Configure the final API base URL directly; HTTPS is still required
for bearer authentication except explicit loopback development endpoints.
Injected HTTP clients are copied, keep their transport and any shorter timeout,
and cannot override the no-redirect policy. Unbounded injected timeouts now use
an explicit configured timeout or the normal 30-second default.

JSON control-plane responses are bounded to 32 MiB by default; deployments with
larger legitimate responses can set `ClientConfig.MaxJSONResponseBytes` using
keyed configuration literals. Artifact downloads retain their separate explicit
size bound. The existing strict wire contract continues to reject unknown
fields; duplicate keys (including aliases of a struct member), malformed UTF-8,
and trailing values also fail closed. This change does not introduce a new wire
version or relax/expand any negotiated optional fields: newer servers must emit
only the fields allowed by the client's existing contract unless an extension
is explicitly negotiated. Ordinary valid responses and distinct map keys are
unchanged. Successful task submission also requires a valid returned task,
nonempty status and matching requested identity; server-assigned IDs remain
accepted when the request does not supply one. Callers must reconcile an
ambiguous submission rather than retrying an unsafe non-idempotent operation.

Application-specific scheduling, task mutation policy, settlement execution,
marketplace operations execution, dashboards, worker supervision, local-agent
rollout, and control-plane storage/authz remain outside this core plugin. Those
concerns may be extracted into a reusable control-plane component later, but
they are not implemented by compute-core.

This plugin intentionally advertises no module, step, trigger, or IaC runtime
capabilities.

## Runtime Backend Reports

`RuntimeBackendReport` is JSON protocol metadata for dependency-light agent
runtime discovery. A backend can only claim `supported` after it supplies
executor providers, runtime profiles, conformance profiles, evidence for
workspace/network/env/proof/cleanup behavior, and a `sha256:` evidence digest.
Degraded or unsupported backends must explain why and must not advertise usable
executors.

Supported rootless/container-style report:

```json
{
  "protocol_version": "compute.v1alpha1",
  "backend_id": "podman-rootless",
  "family": "podman",
  "tool": "podman",
  "version": "v5.0.0",
  "os": "linux",
  "arch": "amd64",
  "status": "supported",
  "isolation_mode": "user-namespace",
  "install_burden": "system-installed",
  "runtime_profiles": ["sandboxed-oci-v1", "container-build-v1"],
  "executor_providers": ["sandboxed-command", "sandboxed-container-build"],
  "executors": [
    {
      "provider": "sandboxed-command",
      "version": "v1.2.3",
      "execution_security_tier": "sandboxed-container",
      "proof_tier": "artifact-hash",
      "image_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "rootfs_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    }
  ],
  "conformance_profiles": ["workspace-network-env-proof-cleanup"],
  "evidence": {
    "digest": "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
    "workspace": true,
    "network": true,
    "env": true,
    "proof": true,
    "cleanup": true,
    "details": ["distroless-static-conformance"]
  },
  "generated_at": "2026-06-09T00:00:00Z"
}
```

Degraded Windows Hyper-V/WSL candidate:

```json
{
  "protocol_version": "compute.v1alpha1",
  "backend_id": "windows-hyper-v-candidate",
  "family": "hyper-v",
  "os": "windows",
  "arch": "amd64",
  "status": "degraded",
  "reason": "runtime candidate detected but conformance has not completed",
  "isolation_mode": "vm-backed-container",
  "install_burden": "wsl-hyper-v",
  "generated_at": "2026-06-09T00:00:00Z"
}
```

Bundled managed containerd/nerdctl report:

```json
{
  "protocol_version": "compute.v1alpha1",
  "backend_id": "managed-containerd-linux-amd64",
  "family": "containerd",
  "tool": "nerdctl",
  "version": "v1.2.3",
  "os": "linux",
  "arch": "amd64",
  "status": "supported",
  "isolation_mode": "user-namespace",
  "install_burden": "bundled",
  "runtime_profiles": ["sandboxed-oci-v1", "container-build-v1"],
  "executor_providers": ["sandboxed-command"],
  "executors": [
    {
      "provider": "sandboxed-command",
      "version": "v1.2.3",
      "execution_security_tier": "sandboxed-container",
      "proof_tier": "artifact-hash",
      "image_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "rootfs_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    }
  ],
  "conformance_profiles": ["workspace-network-env-proof-cleanup"],
  "bundle": {
    "protocol_version": "compute.v1alpha1",
    "bundle_id": "managed-containerd-linux-amd64",
    "family": "containerd",
    "tool": "nerdctl",
    "version": "v1.2.3",
    "os": "linux",
    "arch": "amd64",
    "artifact_name": "managed-containerd-linux-amd64.tar.zst",
    "artifact_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
    "checksum_name": "managed-containerd-linux-amd64.sha256",
    "checksum_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
    "signature_name": "managed-containerd-linux-amd64.sig",
    "signature_digest": "sha256:3333333333333333333333333333333333333333333333333333333333333333",
    "signature_issuer": "workflow-plugin-compute-container-release",
    "signature_key_id": "workflow-compute-container-stable",
    "trust_root_digest": "sha256:4444444444444444444444444444444444444444444444444444444444444444",
    "signature_subject": {
      "artifact_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
      "runtime_family": "containerd",
      "os": "linux",
      "arch": "amd64",
      "version": "v1.2.3",
      "channel": "stable",
      "conformance_profile": "workspace-network-env-proof-cleanup",
      "scoped_store_policy_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
    },
    "valid_until": "2100-01-01T00:00:00Z",
    "update_policy": {
      "channel": "stable",
      "min_supported_version": "v1.2.0"
    },
    "cve_policy": {
      "policy_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
      "blocked_versions": ["v1.1.0"],
      "revoked_key_ids": ["old-workflow-compute-container-stable"],
      "updated_by_version": "v1.2.3"
    },
    "scoped_store": {
      "required": true,
      "namespace_strategy": "opaque-worker-pool-scope",
      "store_strategy": "workflow-owned-content-store",
      "policy_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555",
      "cleanup_required": true,
      "host_global_visibility_forbidden": true
    },
    "supported_targets": [
      {
        "os": "linux",
        "arch": "amd64"
      }
    ],
    "conformance_profile": "workspace-network-env-proof-cleanup",
    "install_burden": "bundled"
  },
  "evidence": {
    "digest": "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
    "workspace": true,
    "network": true,
    "env": true,
    "proof": true,
    "cleanup": true
  },
  "generated_at": "2026-06-11T00:00:00Z"
}
```

## Build & Test

```sh
go build ./...
go test ./... -race -count=1
```

## Release

```sh
git tag v0.1.0
git push origin v0.1.0
```

The release workflow validates `plugin.json`, builds cross-platform binaries
with GoReleaser, and verifies the runtime plugin manifest against the shipped
contract metadata.

CI and tagged releases use wfctl v0.95.1 with the independently reviewed Linux
amd64 release SHA256 and isolated runner-local install directory. The read-only
Release Candidate workflow keeps its explicit `wfctl_version` input. Its
`wfctl_sha256` default belongs only to v0.95.1; for any other release version,
provide the independently reviewed lowercase SHA256 of that version's Linux
amd64 binary. The installer validates the selected release/cache/installed
bytes against that digest before execution. Missing, malformed, or mismatched
pins fail rather than falling back to an unpinned or source-built CLI.
