import CryptoKit
import ExpoModulesCore
import Foundation
import Security

/**
 The passcode's hardware step (KDF v3, src/core/crypto/keys.ts).

 A P-256 key made inside the Secure Enclave. Its private half never leaves the chip. `mix` hashes its
 input to a point on the curve and returns the x-coordinate of key × point (ECDH), which only this
 phone's Secure Enclave can work out. So every passcode guess has to run on this phone: a copy of the
 app's files and Keychain can't be attacked on other hardware.

 The point has to come from a hash. Nobody knows its discrete log, so the key's public half doesn't help:
 with a point made from a known scalar s, key × (s × G) = s × publicKey could be worked out without the
 chip. This is the 2HashDH construction; keys.ts hashes the result together with the input.

 The Secure Enclave uses the key only while the phone is unlocked. Its blob (which only this Secure
 Enclave can use) is kept in the Keychain, this device only, so it isn't in backups or on a new phone.
 The Simulator has no Secure Enclave, so there it's a software key, only so the same code runs.
 */
enum HardwareKey {
  private static let service = "com.cloakpix.hardware-key"
  private static let account = "passcode-v3"
  private static let pointLabel = Data("cloakpix:hardware-point:v3".utf8)

  /// Where the key lives, or nil if this phone has nowhere to keep one.
  static var level: String? {
    #if targetEnvironment(simulator)
    return "software"
    #else
    return SecureEnclave.isAvailable ? "secure-enclave" : nil
    #endif
  }

  /// 32 bytes only this phone's key can compute from `input`. Makes the key on first use.
  /// Callers run on one serial queue, so two calls can't both make a key.
  static func mix(_ input: Data) throws -> Data {
    try sharedSecret(with: point(for: input)).withUnsafeBytes { Data($0) }
  }

  /// Deletes the stored hardware key blob so prior passcode derivations can never be recomputed.
  static func delete() throws {
    let query: [CFString: Any] = [
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: service,
      kSecAttrAccount: account,
    ]
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw HardwareKeyException("Keychain delete failed (\(status))")
    }
  }

  private static func sharedSecret(with point: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
    #if targetEnvironment(simulator)
    let key: P256.KeyAgreement.PrivateKey
    if let blob = try readBlob() {
      key = try P256.KeyAgreement.PrivateKey(rawRepresentation: blob)
    } else {
      key = P256.KeyAgreement.PrivateKey()
      try saveBlob(key.rawRepresentation)
    }
    #else
    guard SecureEnclave.isAvailable else { throw HardwareKeyException("this device has no Secure Enclave") }
    let key: SecureEnclave.P256.KeyAgreement.PrivateKey
    if let blob = try readBlob() {
      key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob)
    } else {
      var error: Unmanaged<CFError>?
      guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, &error) else {
        throw HardwareKeyException("access control: \(String(describing: error?.takeRetainedValue()))")
      }
      key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
      try saveBlob(key.dataRepresentation)
    }
    #endif
    return try key.sharedSecretFromKeyAgreement(with: point)
  }

  /// Hashes `input` to a point on P-256 (try-and-increment on the x-coordinate). About half of all x
  /// values are on the curve. Each round tries 16 candidates whatever happens, so the time taken doesn't
  /// depend on which one lands; the chance that all 16 miss is 1 in 65,536, and then it tries 16 more.
  private static func point(for input: Data) -> P256.KeyAgreement.PublicKey {
    var round: UInt32 = 0
    while true {
      var found: P256.KeyAgreement.PublicKey?
      for i in 0..<UInt32(16) {
        var hash = SHA256()
        hash.update(data: pointLabel)
        var counter = (round &* 16 &+ i).bigEndian
        withUnsafeBytes(of: &counter) { hash.update(bufferPointer: $0) }
        hash.update(data: input)
        let candidate = try? P256.KeyAgreement.PublicKey(compressedRepresentation: Data([0x02]) + Data(hash.finalize()))
        if found == nil { found = candidate }
      }
      if let found { return found }
      round += 1
    }
  }

  private static func readBlob() throws -> Data? {
    let query: [CFString: Any] = [
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: service,
      kSecAttrAccount: account,
      kSecReturnData: true,
      kSecMatchLimit: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    // Anything else (say the phone is locked) is an error, never a reason to make a new key.
    guard status == errSecSuccess, let data = item as? Data else { throw HardwareKeyException("Keychain read failed (\(status))") }
    return data
  }

  private static func saveBlob(_ blob: Data) throws {
    let item: [CFString: Any] = [
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: service,
      kSecAttrAccount: account,
      kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
      kSecValueData: blob,
    ]
    let status = SecItemAdd(item as CFDictionary, nil)
    guard status == errSecSuccess else { throw HardwareKeyException("Keychain write failed (\(status))") }
  }
}

final class HardwareKeyException: GenericException<String> {
  override var reason: String {
    "Hardware key: \(param)"
  }
}
