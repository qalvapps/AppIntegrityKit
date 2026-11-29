import Foundation
import Security
import Testing
@testable import StudioCredentialVault

@Suite("Device-only credential vault")
struct CredentialVaultTests {
    private let service = "com.example.app.provider-keys.v1"
    private let group = "EXAMPLE.com.example.app"

    @Test func scopesEveryOperationAndPreservesOtherRecords() async throws {
        let native = FakeKeychain()
        let vault = KeychainCredentialVault(service: service, accessGroup: group, keychain: native)
        let otherService = KeychainCredentialVault(service: "com.example.other", accessGroup: group, keychain: native)
        let otherGroup = KeychainCredentialVault(service: service, accessGroup: "OTHER.com.example.app", keychain: native)
        try await vault.set(Data("synthetic-one".utf8), for: "gemini")
        try await vault.set(Data("synthetic-two".utf8), for: "openAI")
        try await otherService.set(Data("synthetic-other".utf8), for: "gemini")
        try await otherGroup.set(Data("synthetic-group".utf8), for: "gemini")
        try await vault.set(Data("synthetic-replacement".utf8), for: "gemini")
        #expect(try await vault.data(for: "gemini") == Data("synthetic-replacement".utf8))
        try await vault.removeValue(for: "gemini")
        #expect(try await vault.data(for: "gemini") == nil)
        #expect(try await vault.data(for: "openAI") == Data("synthetic-two".utf8))
        #expect(try await otherService.data(for: "gemini") == Data("synthetic-other".utf8))
        #expect(try await otherGroup.data(for: "gemini") == Data("synthetic-group".utf8))

        for call in native.calls {
            #expect(call.query[kSecClass as String] as? String == kSecClassGenericPassword as String)
            #expect(call.query[kSecAttrService as String] as? String != nil)
            #expect(call.query[kSecAttrAccount as String] as? String != nil)
            #expect(call.query[kSecAttrAccessGroup as String] as? String != nil)
            #expect(call.query[kSecAttrSynchronizable as String] as? Bool == false)
            #if os(macOS)
            #expect(call.query[kSecUseDataProtectionKeychain as String] as? Bool == true)
            #endif
            if let attributes = call.attributes {
                #expect(attributes[kSecAttrAccessible as String] as? String == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
                #expect(attributes[kSecValueData as String] as? Data != nil)
                #expect(attributes[kSecReturnData as String] == nil)
            }
        }
        #expect(native.calls.filter { $0.operation == "update" }.count == 1)
        #expect(native.calls.filter { $0.operation == "delete" }.count == 1)
    }

    @Test(arguments: ["", "bad name", "bad\nname", String(repeating: "a", count: 256)])
    func invalidIdentifiersNeverQueryKeychain(identifier: String) async throws {
        for scope in 0...2 {
            let native = FakeKeychain()
            let vault = KeychainCredentialVault(service: scope == 0 ? identifier : service,
                                               accessGroup: scope == 1 ? identifier : group, keychain: native)
            let account = scope == 2 ? identifier : "gemini"
            await #expect(throws: CredentialVaultError.invalidIdentifier) { try await vault.data(for: account) }
            await #expect(throws: CredentialVaultError.invalidIdentifier) { try await vault.set(Data([1]), for: account) }
            await #expect(throws: CredentialVaultError.invalidIdentifier) { try await vault.removeValue(for: account) }
            #expect(native.calls.isEmpty)
        }
    }

    @Test(arguments: [0, 4_097])
    func invalidSecretsDoNotMutate(count: Int) async throws {
        let native = FakeKeychain()
        let vault = KeychainCredentialVault(service: service, accessGroup: group, keychain: native)
        await #expect(throws: CredentialVaultError.invalidData) {
            try await vault.set(Data(repeating: 1, count: count), for: "gemini")
        }
        #expect(native.calls.isEmpty)
    }

    @Test(arguments: [errSecInteractionNotAllowed, errSecAuthFailed, errSecMissingEntitlement])
    func failuresNeverDeleteOrReturnMissing(status: OSStatus) async throws {
        let native = FakeKeychain()
        let vault = KeychainCredentialVault(service: service, accessGroup: group, keychain: native)
        let original = Data("synthetic-retained".utf8)
        try await vault.set(original, for: "gemini")
        let expected: CredentialVaultError = status == errSecInteractionNotAllowed ? .locked : .keychainStatus(status)
        native.setFailure(status)
        await #expect(throws: expected) { try await vault.data(for: "gemini") }
        await #expect(throws: expected) { try await vault.set(Data([2]), for: "gemini") }
        await #expect(throws: expected) { try await vault.removeValue(for: "gemini") }
        native.setFailure(nil)
        #expect(try await vault.data(for: "gemini") == original)
        // Only the explicitly requested removal was attempted, with no recovery delete.
        #expect(native.calls.filter { $0.operation == "delete" }.count == 1)
    }

    @Test func duplicateUpdateFailurePreservesOriginal() async throws {
        let native = FakeKeychain(updateFailure: errSecInteractionNotAllowed)
        let vault = KeychainCredentialVault(service: service, accessGroup: group, keychain: native)
        try await vault.set(Data([1]), for: "gemini")
        await #expect(throws: CredentialVaultError.locked) { try await vault.set(Data([2]), for: "gemini") }
        #expect(try await vault.data(for: "gemini") == Data([1]))
        #expect(native.calls.allSatisfy { $0.operation != "delete" })
    }

    @Test func malformedSuccessfulReadIsNotMissingOrRewritten() async throws {
        let native = FakeKeychain(malformedRead: true)
        let vault = KeychainCredentialVault(service: service, accessGroup: group, keychain: native)
        await #expect(throws: CredentialVaultError.invalidData) { try await vault.data(for: "gemini") }
        #expect(native.calls.count == 1)
    }

    @Test func missingRemovalIsIdempotent() async throws {
        let native = FakeKeychain()
        let vault = KeychainCredentialVault(service: service, accessGroup: group, keychain: native)
        #expect(try await vault.data(for: "gemini") == nil)
        try await vault.removeValue(for: "gemini")
        try await vault.removeValue(for: "gemini")
    }
}

// SecItem calls are synchronous. All mutable synthetic state is protected by this
// lock; snapshots are inspected only by tests. This type never enters production.
private final class FakeKeychain: VaultKeychain, @unchecked Sendable {
    struct Call {
        let operation: String
        let query: [String: Any]
        let attributes: [String: Any]?
    }
    private let lock = NSLock()
    private var records: [String: Data] = [:]
    private var history: [Call] = []
    private var failure: OSStatus?
    private let updateFailure: OSStatus?
    private let malformedRead: Bool

    init(updateFailure: OSStatus? = nil, malformedRead: Bool = false) {
        self.updateFailure = updateFailure
        self.malformedRead = malformedRead
    }

    var calls: [Call] { lock.withLock { history } }
    func setFailure(_ status: OSStatus?) { lock.withLock { failure = status } }

    func copy(_ query: [String: Any]) -> (OSStatus, CFTypeRef?) {
        lock.withLock {
            history.append(Call(operation: "copy", query: query, attributes: nil))
            if let failure { return (failure, nil) }
            if malformedRead { return (errSecSuccess, nil) }
            guard let data = records[identity(query)] else { return (errSecItemNotFound, nil) }
            return (errSecSuccess, data as NSData)
        }
    }

    func add(_ attributes: [String: Any]) -> OSStatus {
        lock.withLock {
            history.append(Call(operation: "add", query: attributes, attributes: attributes))
            if let failure { return failure }
            let key = identity(attributes)
            guard records[key] == nil else { return errSecDuplicateItem }
            guard let data = attributes[kSecValueData as String] as? Data else { return errSecParam }
            records[key] = data
            return errSecSuccess
        }
    }

    func update(_ query: [String: Any], attributes: [String: Any]) -> OSStatus {
        lock.withLock {
            history.append(Call(operation: "update", query: query, attributes: attributes))
            if let failure = failure ?? updateFailure { return failure }
            let key = identity(query)
            guard records[key] != nil else { return errSecItemNotFound }
            records[key] = attributes[kSecValueData as String] as? Data
            return errSecSuccess
        }
    }

    func delete(_ query: [String: Any]) -> OSStatus {
        lock.withLock {
            history.append(Call(operation: "delete", query: query, attributes: nil))
            if let failure { return failure }
            return records.removeValue(forKey: identity(query)) == nil ? errSecItemNotFound : errSecSuccess
        }
    }

    private func identity(_ query: [String: Any]) -> String {
        [kSecAttrService, kSecAttrAccount, kSecAttrAccessGroup].map { query[$0 as String] as? String ?? "" }.joined(separator: "|")
    }
}
