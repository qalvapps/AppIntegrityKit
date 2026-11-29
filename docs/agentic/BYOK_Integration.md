# Customer-owned model keys and AppIntegrityKit

MealLedger is the first studio reference for a direct bring-your-own-key (BYOK)
model client. Its reusable provider client is published separately as
[StudioAIKit 0.1.0](https://github.com/qalvapps/StudioAIKit/tree/0.1.0); see the
[MealLedger handover](https://github.com/qalvapps/mealledger/blob/main/AGENT-HANDOVER.md).
It deliberately does not extend AppIntegrityKit's attestation or session wire
protocol. This is an additive consumer integration decision, not a release of
new AppIntegrityKit runtime behavior.

## Separate authorities

| Boundary | Authority | Credential destination |
| --- | --- | --- |
| Local paid app feature | RevenueCat's verified lifetime `pro` entitlement | RevenueCat SDK and the configured store only |
| Direct customer-funded model request | Customer's provider key and provider account policy | Exactly the selected provider's fixed HTTPS endpoint |
| Studio-owned paid backend, if introduced later | Verified app integrity plus independently verified purchase and product policy | Studio product edge only |

A model key proves neither app ownership nor app integrity. An App Attest
assertion proves neither provider billing access nor nutrition accuracy.
AppIntegrity sessions must never be attached to requests sent to Gemini,
OpenAI, Anthropic or xAI. Customer provider keys must never be copied into
AppIntegrity credentials, entitlement evidence, delegated grants or diagnostics.

## Direct-provider integration

- Store separate provider keys in an actor-owned, device-only Keychain service.
- Select provider and model explicitly. Do not forward an old key to a new
  provider, automatically change providers, or automatically retry billable work.
- Validate the destination before dispatch and reject redirects. Send keys in
  the provider's authentication header, never in URLs or meal payloads.
- Use ephemeral networking, bounded payload/response sizes and cancellation.
- Keep typed/manual diary input independent of provider access. Require review
  before saving estimates; preserve a draft on provider failures.
- Do not represent direct requests as protected by the studio's App Attest
  edge: there is no such edge in this flow. Keys are customer authority on an
  untrusted client and can still be exposed on a compromised device.

If a future studio proxy stores keys or funds inference, review it as a new
privileged boundary. Establish per-product/environment identity, authorization,
request replay and spend controls, retention and revocation before adopting
AppIntegrityKit there. Do not retrofit a client flag claiming BYOK as a bypass
to an existing product edge's entitlement or quota checks.

## Compatibility and evidence

No signed bytes, scopes, server policies, verifier behavior or existing
consumer configuration change. Protocol v1 and delegated-submission v1 stay
unchanged. MealLedger's synthetic tests establish local request construction,
credential isolation, denied redirects, validation and cancellation. Live
provider account/billing checks and physical-device Keychain checks remain
distinct acceptance evidence; they are not implied by an attestation test.

## Compatibility of this addition

This guide adds no Swift API, Python API, package product, dependency, default,
network request, protocol field or verifier rule. Existing consumers need no
configuration, local storage or server migration; no package tag is moved.
MealLedger is not being recorded as a verified App Attest consumer. Its
development install and photo tests do not prove App Attest or production
provider behavior.

The studio's current iOS apps use iOS 26 or later. This documentation does not
change the package manifest's existing deployment declarations. Compatibility
here means preserving existing APIs, defaults, stored records and protocol bytes;
it is not a requirement to keep supporting older iOS app releases. The separation
between StudioAIKit and AppIntegrityKit follows their trust responsibilities,
not their minimum OS versions. Do not add StudioAIKit as an AppIntegrityKit
dependency or move meal/body-photo models into this integrity library.

The Keychain vault, upload-consent UI, RevenueCat purchase policy and image
normalization remain host responsibilities. A shared storage helper, if later
needed by multiple consumers, requires a separate reviewed opt-in API; this
guide does not change the existing credential/session records or adapters.
