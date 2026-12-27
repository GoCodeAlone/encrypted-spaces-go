# encrypted-spaces-go

Go Encrypted Spaces operation-log and modeled proof fixture library.

This module carries Workflow-facing Encrypted Spaces primitives while tracking
upstream `signalapp/libsignal` releases. The checked-in deterministic fixtures are
local models referencing `signalapp/libsignal`
`v0.96.4`, published 2026-06-25. The manifest records that fixture baseline
separately from the latest upstream release observed by the drift workflow.
Neither the modeled fixture baseline nor a newer release observation establishes
official upstream vector qualification, wire compatibility, or production trust.

Initial releases are intentionally staged:

- `v0.1.0`: operation log, epochs, retention, and fake/no-proof verification for
  Workflow composition tests.
- `v0.2.0`: modeled-fixture proof verification ports for membership,
  proof transcript, and key transparency domains.
- `v0.3.0`: modeled fixture manifest and observed release metadata for downstream
  Workflow plugins.
- `v0.4.0`: proof policy and evidence APIs over the modeled membership,
  operation commitment, and key-transparency checkpoint surfaces.
- `v0.5.0`: state snapshot primitives for Workflow-owned Encrypted Spaces
  lifecycle proofs.
- `v0.6.0`: opaque private membership credential and presentation helpers for
  Workflow admission/revocation proofs without plaintext member IDs in stored
  credential artifacts.

The manifest records `zkgroup`, `zkcredential`, `poksho`, and `keytrans`
using the existing `vector-backed` status token. Here that token means only
coverage by checked-in local modeled fixtures referencing `signalapp/libsignal`
`v0.96.4`, not official upstream vectors or production qualification. Public
proof coverage reports name the fixture baseline, not the latest observed
release. Message backup and SVR/SVRB proof semantics remain deferred.

Fake/no-proof verification and local modeled fixture tests are not production
authority. Structured proof reports describe local implementation results, not
independent authorization or official cryptographic equivalence. Production
acceptance of untrusted operations requires separately qualified proof semantics
and an independently established trust policy.

The `zkgroup` private membership credential helpers are a local Workflow proof
subset. They use domain-separated HMAC credentials and presentations to hide
plaintext member IDs from stored artifacts and to bind admission to an audience,
operation, epoch, expiry, and revocation list. They are not a full official
Signal `zkgroup` zero-knowledge implementation; reports expose that
non-equivalence so downstream plugins do not mistake the local subset for
upstream group credential parity.

This module is an offline modeled proof and operation-log library. It
does not register Signal accounts, link devices, send or receive Signal
messages, reserve usernames, upload backups, or contact the official Signal
service.

## Proof APIs

`proof.VectorPolicy()` composes the existing locally modeled primitives into a
proof evaluation surface. Its results are not a production-readiness claim:

- membership credential checks use the local `zkgroup` fixture models;
- operation commitments are checked against deterministic `operationlog`
  digests without exposing operation ciphertext;
- key-transparency checkpoint checks use the local `keytrans` fixture models,
  including freshness relative to the caller's previous tree size;
- `proof.NewOperationEvidence` serializes operation ID, digest, epochs,
  ciphertext size, and proof reports without plaintext operation bodies, nonces,
  associated data, or key material.

`verification.ProofCoverageReport()` remains conservative: it reports
message-backup and SVR/SVRB as deferred and does not claim production equivalence
for the modeled fixture domains.

## Packages

- `operationlog`: deterministic commitments, idempotent append replay, conflict
  reports, retention boundaries, and fast-forward checkpoints for encrypted
  operations.
- `epochs`: key epoch rotation and membership epoch updates used to reject
  removed members before appending operations.
- `zkgroup`: local modeled-fixture membership credential checks plus local opaque
  private membership credential helpers for Workflow scenario proofs.
- `proof`: local modeled-fixture proof policy adapters for membership credentials,
  operation commitments, key-transparency checkpoint freshness, and redacted
  proof evidence serialization.
- `verification`: fake/no-proof verification reports for Workflow composition
  tests plus coverage reports for modeled and deferred proof domains.
  Fake reports always set `ProductionReady` to `false`; message-backup and
  SVR/SVRB remain deferred until stable upstream proof vectors are carried.
- `internal/upstream`: upstream release and vector coverage manifest used by
  drift checks and downstream Workflow plugins.
