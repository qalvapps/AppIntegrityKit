import Foundation
import Security

/// Safe diagnostics contain only a category or OSStatus, never a query or secret.
public enum CredentialVaultError: Error, Equatable, Sendable {
    case invalidIdentifier
    case invalidData
    case locked
    case keychainStatus(Int32)
}

/// Opt-in local storage, independent of App Attest and provider networking.
/// Use a dedicated service and the host's exact signed Keychain access group.
/// Identifiers are non-secret metadata. No values are cached or logged.
public actor KeychainCredentialVault {
    private let service: String
    private let accessGroup: String
    private let keychain: any VaultKeychain

    public init(service: String, accessGroup: String) {
        self.service = service
        self.accessGroup = accessGroup
        self.keychain = SystemVaultKeychain()
    }

    // Injection is internal: consumers cannot accidentally select a test store.
    init(service: String, accessGroup: String, keychain: any VaultKeychain) {
        self.service = service
        self.accessGroup = accessGroup
        self.keychain = keychain
    }

    public func data(for account: String) throws -> Data? {
        var query = try baseQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        let (status, value) = keychain.copy(query)
        switch status {
        case errSecSuccess:
            guard let data = value as? Data, (1...4_096).contains(data.count) else {
                throw CredentialVaultError.invalidData
            }
            return data
        case errSecItemNotFound: return nil
        default: throw error(for: status)
        }
    }

    /// Add-or-update preserves an existing record if an operation fails.
    public func set(_ data: Data, for account: String) throws {
        let query = try baseQuery(account: account)
        guard (1...4_096).contains(data.count) else { throw CredentialVaultError.invalidData }
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        var addition = query
        attributes.forEach { addition[$0.key] = $0.value }
        switch keychain.add(addition) {
        case errSecSuccess: return
        case errSecDuplicateItem:
            let status = keychain.update(query, attributes: attributes)
            guard status == errSecSuccess else { throw error(for: status) }
        case let status: throw error(for: status)
        }
    }

    /// Deletes only this service/account/access-group record; missing is success.
    public func removeValue(for account: String) throws {
        let status = keychain.delete(try baseQuery(account: account))
        switch status {
        case errSecSuccess, errSecItemNotFound: return
        default: throw error(for: status)
        }
    }

    private func baseQuery(account: String) throws -> [String: Any] {
        guard Self.validIdentifier(service), Self.validIdentifier(accessGroup),
              Self.validIdentifier(account) else { throw CredentialVaultError.invalidIdentifier }
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: accessGroup,
            kSecAttrSynchronizable as String: false
        ]
        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif
        return query
    }

    private static func validIdentifier(_ value: String) -> Bool {
        (1...255).contains(value.utf8.count) && value.utf8.allSatisfy { (33...126).contains($0) }
    }

    private func error(for status: OSStatus) -> CredentialVaultError {
        status == errSecInteractionNotAllowed ? .locked : .keychainStatus(status)
    }
}

protocol VaultKeychain: Sendable {
    func copy(_ query: [String: Any]) -> (OSStatus, CFTypeRef?)
    func add(_ attributes: [String: Any]) -> OSStatus
    func update(_ query: [String: Any], attributes: [String: Any]) -> OSStatus
    func delete(_ query: [String: Any]) -> OSStatus
}

private struct SystemVaultKeychain: VaultKeychain {
    func copy(_ query: [String: Any]) -> (OSStatus, CFTypeRef?) {
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        return (status, result)
    }

    func add(_ attributes: [String: Any]) -> OSStatus {
        SecItemAdd(attributes as CFDictionary, nil)
    }

    func update(_ query: [String: Any], attributes: [String: Any]) -> OSStatus {
        SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
    }

    func delete(_ query: [String: Any]) -> OSStatus {
        SecItemDelete(query as CFDictionary)
    }
}
