# AppIntegrityKit

AppIntegrityKit is Qalv's reusable Apple App Attest client and server-verifier
product. It gives first-party Apple apps a versioned way to register an
attested installation and exchange assertions for short-lived, product-scoped
backend sessions. Its additive delegated-submission-grant contract lets a
supported containing app provision one-use authority for an unsupported
extension without making that extension an App Attest client or lengthening
normal sessions.

The repository has two deliverables:

- `AppIntegrityKit`: a Swift Package consumed by iOS and watchOS apps.
- `app-integrity-verifier`: a Python package consumed by product backends.

TideTables/GoodTides is the first reference integration. Pawtrait has a
verified development-device integration through the shared studio backend; see
the [integration handover](docs/INTEGRATION-HANDOFF.md) for current consumers.
Apps share implementation and protocol, never keys, sessions, entitlements, or
backend trust stores.

Delegated grants are separately modelled one-use bearer values. Only an
already-verified product session may issue them; the backend stores only token
hashes, and client material lives in a dedicated shared-Keychain record. See
[the delegated grant protocol](Protocol/delegated-submission-grants-v1.md).

## Status

The repository is in pre-release integration development. The v1 wire models,
Swift client, strict Apple attestation/assertion verifier, Apple validation
sample, and negative vectors are present. The GoodTides reference integration
passes physical-device development and TestFlight production App Attest,
StoreKit Sandbox authorization, scoped-session renewal, and private-worker
access. It is not yet approved as a generally production-supported package:
independent security review, the remaining physical/TestFlight recovery matrix,
and App Store production authorization remain release gates.

AppIntegrityKit provides both the compatible process-local delegated-grant
Keychain adapter and an additive coordinated adapter for a containing app and
extension that share one pool. The coordinated adapter serializes every complete
read/decode/mutate/write operation with a bounded App Group file lock while raw
authority remains in Keychain. Products must opt in and verify the capability;
normal sessions, delegated HTTP v1, existing local pool decoding, and consumers
that do not share a pool between processes are unchanged.

App Attest key replacement or reinstall is not automatic server revocation.
Products that require immediate deliberate rotation must revoke the old binding
while old verified authority remains available; involuntary key loss leaves any
stolen delegated bearer valid only until explicit server revocation or its
short server-owned expiry. AppIntegrityKit must not invent cross-key identity or
silently rebind product state.

## Codex integration workflow

When adopting or hardening AppIntegrityKit in another Qalv app, invoke the
personal Codex skill `$harden-ios-app-integrity` where it is installed (it is
not available on every machine; the handover lists the documents that suffice
without it). It provides the app-integration,
fail-closed Release configuration, built-product inspection, physical-device,
and TestFlight verification workflow used by the reference implementations.

Before adding another product, follow the release-blocking
[consumer adoption plan](docs/agentic/AppIntegrityKit_Consumer_Adoption_Plan.md).
It defines the single product-neutral configuration, migration, preflight, and
cross-product isolation work required before Recipeez or future apps adopt the
package.

The skill is an execution aid, not a specification. This repository's product
specification, threat model, versioned protocol, architecture, and release
checklist remain authoritative.

## Direct customer-funded model requests

Apps using a person's own model-provider key can use the separate
[StudioAIKit package](https://github.com/qalvapps/StudioAIKit/tree/0.1.0).
[The BYOK integration guide](docs/agentic/BYOK_Integration.md) explains its
boundary with app integrity and purchase access. This documentation does not
add an AppIntegrityKit dependency, change existing consumers or make direct
provider calls attested backend operations.

## Swift Package

For adoption on another machine, start with the [integration handover](docs/INTEGRATION-HANDOFF.md).
Use a remote immutable revision until a reviewed tagged release is available:

```swift
.package(
    url: "https://github.com/qalvapps/AppIntegrityKit.git",
    revision: "6d84b9c0af30b5ed43df6f7d4e4d741f16127e49"
)
```

This private repository requires an authorized GitHub identity before package
resolution. Commit the consuming app's `Package.resolved`. A sibling checkout
is an optional package-development override, not a portable app dependency.
Do not select an unpublished `0.1.0` tag or silently upgrade an existing pin.

Apps import the single public library:

```swift
import AppIntegrityKit
```

The shared facade is `AppIntegrity.shared`. Tests and multi-backend apps may
create isolated `AppIntegrity()` instances and inject transports, App Attest
services, and credential stores.

`AppIntegrityError` is a product-neutral typed error and does not conform to
`LocalizedError`. Consumers map its stable `code`, optional `httpStatusCode`
and optional safe `backendCode` into their own localized UI. AppIntegrityKit
must never supply end-user sentences or assume how an app presents recovery.

## Repository verification

```bash
scripts/verify.sh
```

The verification script runs Swift Testing, Python tests, XcodeGen generation,
and an unsigned iOS framework build using temporary build directories.

## Security boundary

AppIntegrityKit proves app-installation integrity; it does not prove a person’s
identity or paid entitlement. Product backends remain responsible for StoreKit
verification, authorization scopes, rate limits, abuse policy, and private
downstream service access.

Read [the threat model](docs/agentic/AppIntegrityKit_Threat_Model.md) and
[protocol v1](Protocol/v1.md) before changing any signed bytes or verifier rule.
