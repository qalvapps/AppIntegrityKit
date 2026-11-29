# AppIntegrityKit Architecture

## Repository architecture

```text
Swift app -> AppIntegrityKit -> product integrity edge
                                  | challenge/key/session store
                                  | product entitlement and quota policy
                                  v
                            private product worker
```

The Swift library and Python verifier share protocol v1 and deterministic test
vectors. They do not share runtime storage or product policy.

## Swift layers

- `AppIntegrity`: singleton-style public facade and injectable instance.
- `AppIntegrityState`: actor that serializes registration and session renewal.
- `AppAttestServicing`: hardware-backed key/attestation/assertion port.
- `AppIntegrityTransport`: versioned product-edge network port.
- `AppIntegrityCredentialStoring`: persistent key-ID/session port.
- `AppIntegrityDelegatedGrantStoring`: separate shared-Keychain pool and exact
  local request-reservation port for unsupported extensions.
- `AppIntegrityDelegatedGrantCoordinating`: consumer-supplied, non-secret
  cross-process exclusion port for products that share one pool with extensions.
- `DeviceCheckAppAttestService`: production DeviceCheck adapter.
- `KeychainAppIntegrityCredentialStore`: production local storage adapter.
- `KeychainAppIntegrityDelegatedGrantStore`: dedicated single-process
  `AfterFirstUnlockThisDeviceOnly` grant-pool adapter retained for compatible
  consumers that do not share a pool across processes.
- Coordinated Keychain delegated-grant adapter: additive production adapter
  that retains the same Keychain record but serializes every whole-pool
  read/decode/mutate/write through a bounded operating-system-released lock at
  a consumer-supplied App Group location containing no authority material.
- `URLSessionAppIntegrityTransport`: JSON-over-HTTPS adapter.

The facade is immutable and `Sendable`; all mutable orchestration state is actor
isolated. Apps may use `AppIntegrity.shared`, while tests and apps with multiple
backends create separate instances.

Equivalent in-flight session requests are coalesced into one App Attest and
network operation. Requests with different entitlement evidence or refresh
semantics run in sequence. This matters because actors are reentrant at
`await`: actor isolation alone does not prevent two callers from overlapping
key registration or advancing the same App Attest assertion counter.

Actor isolation is likewise process-local. A containing app and extension can
otherwise read the same Keychain pool, independently mutate stale snapshots,
and overwrite a committed reservation. Multi-process consumers therefore use
the coordinated adapter; failure to acquire its bounded lock before mutation is
an availability outcome that returns no delegated authority. Termination during
mutation may leave the caller uncertain, so the record is guaranteed to be a
complete pre- or post-operation state and the next lock owner rereads it. Exact
reservation then rediscovers a committed post-state instead of choosing another
grant. Raw grants never enter the coordination file. The adapter exposes a
non-secret coordination capability version for consumer preflight. The deployed
local record encoding and delegated HTTP v1 remain unchanged, so normal-session
consumers and single-process delegated consumers are not forced through a wire
migration.

The DeviceCheck adapter normalizes Apple failures before they enter client
orchestration. An attestation key rejected for any non-transient DeviceCheck
error is removed and replaced once. An assertion `invalidKey` result restarts
registration once, as does `invalidInput` from an assertion made with a stale
key retained across an app reinstall on older OS releases. A `serverUnavailable`
attestation retains its pending key for a later retry with the same inputs.
These recovery paths are bounded and remain fail-closed if the replacement also
fails.

The product edge can also report `registration_required` when its record for a
previously registered key is missing. The actor clears local credentials and
re-registers once. Deliberate revocation and generic verification failures are
not recoverable signals and never enter this path.

Key replacement is not revocation. A new App Attest key creates an independent
server binding and does not identify or disable an older binding. Product-owned
deliberate rotation revokes the old binding while old verified authority remains
available; involuntary key loss clears stale local authority when detected, but
old delegated authority remains bounded by explicit server revocation or its
original expiry. AppIntegrityKit never infers cross-key continuity.

## Python layers

- `models`: language-neutral protocol values.
- `canonical`: strict base64url and exact-client-data parsing/binding.
- `_cbor`: bounded, duplicate-rejecting CBOR decoding for security artifacts.
- `apple`: Apple-root-pinned attestation and assertion cryptographic validation.
- `ports`: persistence, cryptographic verifier, clock, and token interfaces.
- `delegated`: session-authorized grant issuance, token hashing, exact request
  digesting, and atomic store-consumption orchestration.
- future `service`: atomic registration and session policy orchestration.
- product adapters: FastAPI, Firestore, rate limiting, StoreKit, and cloud IAM.

The core Python package does not know about GoodTides, Recipeez, FastAPI, or
Firestore. Product backends compose those adapters and own authorization.

Delegated submission grants are an additive companion protocol, not a change
to v1 App Attest signed bytes. A product adapter constructs
`VerifiedSessionAuthority` only after validating its existing short-lived
session, supplies server-owned pool policy, and implements the atomic grant
store together with active-key/revocation checks. Product endpoints, payloads,
rate limits, and cost controls remain outside the verifier core.

When a product uses a target outstanding grant count, its adapter supplies the
current monotonic policy revision to both issuance and first-use consumption.
The atomic store reconciles excess active unused records before new use, while
already-consumed exact replay remains valid. AppIntegrityKit defines the port
semantics; each product owns target values, operational sweep policy, and cost
admission.

The attestation verifier accepts the exact `clientDataHash` bytes supplied to
Apple. For protocol v1, the service layer derives those bytes as
`SHA256(base64url_decode(challenge))`; keeping that derivation outside the
cryptographic primitive prevents accidental double hashing.

## Distribution

The opt-in [StudioCredentialVault](../CREDENTIAL-VAULT.md) SwiftPM product is a
separate dependency-free target. It does not participate in App Attest, read
existing integrity/session/grant records or alter existing defaults. Its actor
scopes every operation to an explicit service/account/signed access group and
uses non-synchronizable `WhenUnlockedThisDeviceOnly` data. Provider networking,
consent and per-provider key selection remain host responsibilities.

SwiftPM is primary. `scripts/make_xcframework.sh` creates an XCFramework for
binary consumers, and `scripts/create_docs.sh` generates DocC. Neither artifact
contains product configuration or credentials.
