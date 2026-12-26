# Lease attempt binding v1 — portable contract and adoption guidance

Status: additive public contract candidate. Issuance, activation, storage, and authorization policy belong to consuming hosts. No feature activation occurs in this library.

## Motivation and boundaries

Distributed compute can retry or resume work after an interruption. A stable logical lease, task or artifact identity and a distinct execution generation serve different purposes. The generation correlates evidence with the particular authority under which it was produced. This contract provides interoperable wire fields and validation helpers without changing existing logical identities, assuming clock agreement, or imposing synchronized software releases. Existing credential, execution tier, attestation, provider, and persistence boundaries remain authoritative.

## Wire contract

- Capability tag: lease-attempt-binding-v1. A worker advertises support only when its lease, proof, and artifact paths implement it. A capability snapshot by itself is not server negotiation.
- Header X-Workflow-Compute-Lease-Attempt-Binding: v1 negotiates the wire version. Accept one exact supported value; reject duplicate, list, or ambiguous values. The SDK requests this version on lease/proof read methods. Older hosts may ignore the request header and return the original shape.
- Optional Lease.lease_attempt_id identifies a generation issued by the host. It is exactly 64 lowercase hexadecimal characters encoding a nonzero 32-byte value. Hosts generate unpredictable unique values and atomically associate them with scope and authoritative assignment. The value is an opaque correlation identifier, not a bearer token. A present field requires the capability tag; capability without the field remains compatible with older hosts. Workers requiring negotiation must require the explicitly issued generation; never infer it from a timestamp, other identifiers, or capability echo.
- Optional ProofReceipt.lease_attempt_id retains the exact issued generation in the signed receipt. Omitted fields preserve historical JSON and signature bytes. Nonempty fields must be canonical; the existing signature functions include the field. ValidateLeaseAttemptBinding(expected, submitted) refuses missing, malformed, or unequal bindings and does not replace authentication, expiry, scope, or independent verification. Expected binding comes from the consuming host's current authority. Legacy mode is an explicit policy choice, not an empty binding.
- Call ValidateLeaseAttemptJSON with bounded raw top-level JSON before strict typed ingress decoding wherever proofs are received. It distinguishes omitted from explicit null/empty, rejects non-string, alternate case or duplicate (including escaped) fields, and ignores nested application payloads. The caller still performs strict full-object validation and explicit legacy negotiation decisions; an explicit field is never interpreted as absence.
- Authenticated artifact/log upload uses X-Workflow-Compute-Lease-Attempt-ID with one exact issued value. Hosts associate metadata with the generation through authorization, storage, publication, and proof validation. Ref identity and generation authority are separate; existing authorization checks remain required. Public TaskArtifact wire shape is unchanged.
- Older strict SDKs reject unknown response fields. Preserve original legacy records; use negotiated responses for full new records and explicit upgrade-required refusal when a signed record cannot be represented faithfully. Do not strip or rewrite a signed field. SDK proof reads now reject malformed nonempty generations without imposing new full validation on legacy receipts. Do not equate transport negotiation or HMAC with independent attestation.

## Adoption and compatibility gates

1. Public protocol helpers, JSON/signature compatibility tests, strict reader tests, normal library release gates.
2. Host-owned generation issuance, current-assignment enforcement, durable atomic state/evidence and compatibility policy. Keep authority and persistence in the host, rather than in this library or runtime provider. Qualify generation-aware artifact publication/readback before enabling affected execution paths.
3. Worker negotiation and signed-receipt/artifact integration against old/new compatible hosts. New worker on old host stays explicitly legacy if permitted; new host checks worker support and avoids silent downgrade. Independent releases can coexist within negotiated contracts. Any old server writer that cannot enforce new authority must not be allowed to erase or bypass it once activated.
4. Host acceptance validation of restart/interruption, retry, replay and concurrent delivery, artifact/evidence attribution, and rollback. Each execution tier retains its original independent verification requirements; qualify that tier before claiming support.

## Contract regression coverage

Validate canonical generation encoding, malformed and missing bindings, exact current binding, original signature vectors, signature mutation/stripping, raw JSON ambiguity, strict legacy versus negotiated reads, and SDK compatibility with old and new response shapes. Consuming hosts separately exercise registered API, durable transaction/clock, artifact storage, credential/scope and lifecycle scenarios. Library tests do not certify host behavior or deployment readiness.
