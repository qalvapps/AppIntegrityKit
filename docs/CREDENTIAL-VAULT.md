# Optional device credential vault

`StudioCredentialVault` is an additive SwiftPM library product in this repository.
It has no dependency on AppIntegrityKit, DeviceCheck, a provider SDK or networking.
Existing `AppIntegrityKit` consumers, defaults, Keychain records, deployment
declarations, Python verifier and wire protocols are unchanged. This companion
is source-distributed through SwiftPM; existing AppIntegrityKit XCFramework/DocC
scripts continue to package the existing attestation product only.

```swift
import StudioCredentialVault

let vault = KeychainCredentialVault(
    service: "com.example.app.provider-keys.v1",
    accessGroup: "SIGNED_PREFIX.com.example.app"
)
// Pass user-entered bytes; never put a real key in source or logs.
try await vault.set(userEnteredBytes, for: "chosen-provider")
let bytes = try await vault.data(for: "chosen-provider")
try await vault.removeValue(for: "chosen-provider")
```

Provide the host's **actual signed Keychain access group**, not an assumed Team
ID. A bundle's application-identifier prefix can differ from its Team ID.
Choose a dedicated service and stable per-provider/account identifier. All three
identifiers are non-secret metadata, bounded to 1...255 printable ASCII bytes.
Every operation validates and scopes by class, service, account, exact group
and non-synchronizable policy. There is no broad fallback, list/export, bulk
delete or shared credential singleton. An invalid identifier fails before an OS
query. Missing read returns nil; inaccessible/unauthorized/corrupt data throws.

Values are opaque 1...4096-byte Data. The host owns provider-specific format
validation. Keychain calls run on an actor with no intervening await during a
native operation. Writes use add-or-update; they never delete an existing record
to recover from a failed save. Locked/unavailable errors preserve records, and
diagnostics contain only a category or OSStatus, never a value/query. Independent
actors/processes still obey ordinary per-record Keychain semantics; this is not
a transaction coordinator for multi-record authority or delegated-grant pools.

Protection is `WhenUnlockedThisDeviceOnly`, with `kSecAttrSynchronizable=false`.
On macOS every operation selects the data-protection Keychain. There is no
iCloud synchronization or migration to another device. ThisDeviceOnly is not
a promise that no encrypted backup can contain an item restorable to the same
device. A device without a passcode counts as unlocked. This vault adds no
biometric/user-presence gate and does not change protection classes silently
for existing attestation/session records.

## Network boundary and residual risk

The vault itself never makes network calls. Direct BYOK **must send** the key to
the selected provider to authenticate, inside that provider's HTTPS authentication
header. Never put it in a URL, model prompt, analytics, crash metadata or exports,
and never forward it through studio services or a different provider. The host
owns explicit recipient/billing consent, provider/account binding, fixed HTTPS
destinations, redirect rejection, ephemeral sessions, no credential/cookie/cache
stores and safe errors. Header shape cannot prove which provider issued a key.

The secret necessarily exists in app/request memory while used. Swift Data and
String copies cannot provide a reliable zeroization guarantee. Keychain/TLS
cannot prevent a compromised OS/app process, trusted provider or an explicitly
trusted interception environment from observing an in-use credential. Normal
platform TLS trust remains in use; certificate pinning, hardware non-exportable
provider keys and absolute protection from runtime instrumentation are not
claimed. Prefer provider-side restricted keys and spending limits when offered;
revocation/rotation is performed through the owning provider account.

## Adoption and acceptance

Existing consumers opt in by linking this product; no automatic integration or
App Attest entitlement is added. Preserve an app's existing service, account,
group and value encoding on adoption. Prove with a synthetic legacy record that
the exact group can read/update the original record. An inaccessible record is
not missing: do not clear it, reset identities or fall back to a broad search.

Synthetic tests cover exact queries, account/service/group isolation,
add/update/remove, invalid input, malformed reads and non-destructive failures.
They do not prove hardware lock enforcement. Receiving apps must verify signed
entitlements, app-host native Keychain CRUD and existing-record compatibility,
then physical lock/unlock behavior. Keep physical-device and live-provider
acceptance distinct from a successful package build.

Apple references checked 29 November 2026:
[access groups](https://developer.apple.com/documentation/security/ksecattraccessgroup),
[accessibility and backup behavior](https://developer.apple.com/documentation/security/restricting-keychain-item-accessibility),
[device-only unlocked access](https://developer.apple.com/documentation/security/ksecattraccessiblewhenunlockedthisdeviceonly),
[macOS data-protection Keychain](https://developer.apple.com/documentation/security/ksecusedataprotectionkeychain).

Implementation references: `swift-security-expert`'s `keychain-fundamentals.md`
(native CRUD/status handling), `credential-storage-patterns.md` (secret lifecycle),
`keychain-access-control.md` (protection class), `common-anti-patterns.md`
(unsafe persistence/recovery) and `testing-security-code.md` (synthetic versus
signed-host/physical evidence). These are guidance sources, not dependencies.
