import ExpoModulesCore
import Foundation
import Darwin
#if canImport(ExpoVideo)
import ExpoVideo
#endif

/**
 Native pieces of the vault that JS can't do well:

 - `argon2id`: the passcode key derivation (src/core/crypto/keys.ts), using the Argon2 C code in
   ../cpp/argon2 (with ARM64 NEON acceleration). Each lane runs on its own thread.
 - `hardwareKeyLevel` / `hardwareKeyMix`: the passcode's Secure Enclave step (HardwareKey.swift).
 - Chunked AES-256-GCM file encryption/decryption, a read-back check that writes nothing, in-memory
   thumbnail creation/decoding, and zero-disk streaming video playback on prioritized dedicated queues
   (VaultCrypto.swift, VaultVideoStream.swift).
 - `excludeFromBackup`: keeps the vault's folders out of iCloud and computer backups.
 - `imageHasLocation` / `videoHasLocation` / `removeImageLocation`: location in copies leaving the
   vault (LocationRemover.swift).
 */
public class VaultNativeModule: Module {
  // Its own serial queue: Expo's default AsyncFunction queue is shared by every module, and a run here
  // can take up to a second. Serial also means two unlock attempts never hold 2 × 128 MiB at once.
  private let argon2Queue = DispatchQueue(label: "com.cloakpix.argon2", qos: .userInitiated)
  // Serial, so two calls never both make the hardware key.
  private let hardwareKeyQueue = DispatchQueue(label: "com.cloakpix.hardware-key", qos: .userInitiated)
  // High-priority concurrent queue for UI-facing work (thumbnails, active viewer decrypts, index/small AES).
  private let interactiveQueue = DispatchQueue(label: "com.cloakpix.interactive", qos: .userInitiated, attributes: .concurrent)
  // Background concurrent queue for parallel import workers, cleanup listings, and location checks.
  private let workerQueue = DispatchQueue(label: "com.cloakpix.workers", qos: .utility, attributes: .concurrent)
  private let clockBootId = securityBootId()
  private let clockTimebase: mach_timebase_info_data_t = {
    var info = mach_timebase_info_data_t()
    mach_timebase_info(&info)
    return info
  }()

  public func definition() -> ModuleDefinition {
    Name("VaultNative")

    OnCreate {
      #if canImport(ExpoVideo)
      VideoAssetTransportRegistry.registerProvider(VaultVideoTransportProvider.shared)
      #endif
    }

    OnDestroy {
      VaultVideoStreamRegistry.shared.closeAll()
    }

    Function("securityClock") { () -> [String: Any] in
      // Unlike wall time (or mach_absolute_time), this includes time spent asleep.
      let milliseconds = Double(mach_continuous_time()) * Double(self.clockTimebase.numer) / Double(self.clockTimebase.denom) / 1_000_000
      return ["uptimeMs": milliseconds, "bootId": self.clockBootId]
    }

    Function("cancelOperation") { (opId: String) -> Void in
      VaultCancellation.shared.cancel(opId)
    }

    Function("cancelAllOperations") { () -> Void in
      VaultCancellation.shared.cancelAll()
    }

    Function("deviceThermalAndPower") { () -> [String: Bool] in
      VaultCrypto.deviceThermalAndPower()
    }

    AsyncFunction("argon2id") { (password: Data, salt: Data, iterations: Int, memoryKiB: Int, parallelism: Int, length: Int) throws -> Data in
      guard iterations > 0, parallelism > 0, parallelism <= 0x00ffffff, length >= 16,
            let iter = UInt32(exactly: iterations),
            let mem = UInt32(exactly: memoryKiB),
            let lanes = UInt32(exactly: parallelism),
            Int64(memoryKiB) >= Int64(8) * Int64(parallelism)
      else {
        throw Argon2Exception("invalid parameters")
      }
      var output = Data(count: length)
      let status = output.withUnsafeMutableBytes { out in
        password.withUnsafeBytes { pwd in
          salt.withUnsafeBytes { saltBytes in
            argon2id_hash_raw(
              iter, mem, lanes,
              pwd.baseAddress, pwd.count,
              saltBytes.baseAddress, saltBytes.count,
              out.baseAddress, out.count
            )
          }
        }
      }
      guard status == 0 else {
        throw Argon2Exception(String(cString: argon2_error_message(status)))
      }
      return output
    }
    .runOnQueue(argon2Queue)

    AsyncFunction("hardwareKeyLevel") { () -> String? in
      HardwareKey.level
    }
    .runOnQueue(hardwareKeyQueue)

    AsyncFunction("hardwareKeyMix") { (input: Data) throws -> Data in
      guard input.count >= 32 else { throw HardwareKeyException("input too short") }
      return try HardwareKey.mix(input)
    }
    .runOnQueue(hardwareKeyQueue)

    AsyncFunction("deleteHardwareKey") { () throws -> Void in
      try HardwareKey.delete()
    }
    .runOnQueue(hardwareKeyQueue)

    AsyncFunction("sealBytes") { (plaintext: Data, key: Data, context: String) throws -> Data in
      try VaultCrypto.sealBytes(plaintext, keyData: key, context: context)
    }
    .runOnQueue(interactiveQueue)

    AsyncFunction("openBytes") { (combined: Data, key: Data, context: String) throws -> Data in
      try VaultCrypto.openBytes(combined, keyData: key, context: context)
    }
    .runOnQueue(interactiveQueue)

    AsyncFunction("encryptFile") { (sourceUri: String, destUri: String, masterKey: Data, itemId: String, itemKey: Data?, wrappedKey: Data?, opId: String?) throws -> Double in
      let size = try VaultCrypto.encryptFile(
        sourceURL: try fileURL(sourceUri),
        destURL: try fileURL(destUri),
        masterKeyData: masterKey,
        itemId: itemId,
        itemKeyData: itemKey,
        wrappedKeyData: wrappedKey,
        opId: opId
      )
      return Double(size)
    }
    .runOnQueue(workerQueue)

    AsyncFunction("decryptFile") { (sourceUri: String, destUri: String, masterKey: Data, itemId: String, opId: String?) throws -> Void in
      try VaultCrypto.decryptFile(
        sourceURL: try fileURL(sourceUri),
        destURL: try fileURL(destUri),
        masterKeyData: masterKey,
        itemId: itemId,
        opId: opId
      )
    }
    .runOnQueue(interactiveQueue)

    AsyncFunction("decryptFileBackground") { (sourceUri: String, destUri: String, masterKey: Data, itemId: String, opId: String?) throws -> Void in
      try VaultCrypto.decryptFile(
        sourceURL: try fileURL(sourceUri),
        destURL: try fileURL(destUri),
        masterKeyData: masterKey,
        itemId: itemId,
        opId: opId
      )
    }
    .runOnQueue(workerQueue)

    // Reads an item file back without writing anything (VaultCrypto.checkFile). Resolves true, or rejects.
    AsyncFunction("checkFile") { (sourceUri: String, masterKey: Data, itemId: String, plainSize: Double, full: Bool, opId: String?) throws -> Bool in
      guard plainSize >= 0, plainSize == plainSize.rounded(), plainSize < 9.0e15 else {
        throw VaultCryptoException("Damaged Cloakpix file")
      }
      try VaultCrypto.checkFile(
        sourceURL: try fileURL(sourceUri),
        masterKeyData: masterKey,
        itemId: itemId,
        plainSize: Int64(plainSize),
        full: full,
        opId: opId
      )
      return true
    }
    .runOnQueue(workerQueue)

    AsyncFunction("createEncryptedThumbnail") { (sourceUri: String, destUri: String, masterKey: Data, itemId: String, itemKey: Data, wrappedKey: Data, maxShortSide: Int, quality: Double) throws -> Bool in
      try VaultCrypto.createEncryptedThumbnail(
        sourceURL: try fileURL(sourceUri),
        destURL: try fileURL(destUri),
        masterKeyData: masterKey,
        itemId: itemId,
        itemKeyData: itemKey,
        wrappedKeyData: wrappedKey,
        maxShortSide: maxShortSide,
        quality: quality
      )
    }
    .runOnQueue(workerQueue)

    AsyncFunction("decryptThumbnailImage") { (sourceUri: String, masterKey: Data, itemId: String) throws -> VaultImageRef? in
      try VaultCrypto.decryptThumbnailImage(
        sourceURL: try fileURL(sourceUri),
        masterKeyData: masterKey,
        itemId: itemId
      )
    }
    .runOnQueue(interactiveQueue)

    // The same, decoded with its short side at `maxShortSide` pixels when the stored JPEG is bigger than that. Its own
    // function, not a fourth argument: a binary without it then has no such function (JS checks for it) instead of
    // rejecting every call that passes four arguments to `decryptThumbnailImage`.
    AsyncFunction("decryptThumbnailImageSized") { (sourceUri: String, masterKey: Data, itemId: String, maxShortSide: Int) throws -> VaultImageRef? in
      try VaultCrypto.decryptThumbnailImage(
        sourceURL: try fileURL(sourceUri),
        masterKeyData: masterKey,
        itemId: itemId,
        maxShortSide: maxShortSide
      )
    }
    .runOnQueue(interactiveQueue)

    AsyncFunction("openVideoStream") { (sourceUri: String, masterKey: Data, itemId: String, ext: String) throws -> [String: String]? in
      #if canImport(ExpoVideo)
      return try VaultVideoStreamRegistry.shared.openStream(
        sourceURL: try fileURL(sourceUri),
        masterKeyData: masterKey,
        itemId: itemId,
        ext: ext
      )
      #else
      return nil
      #endif
    }
    .runOnQueue(interactiveQueue)

    Function("closeVideoStream") { (streamId: String) -> Void in
      VaultVideoStreamRegistry.shared.closeStream(streamId)
    }

    Function("closeAllVideoStreams") { () -> Void in
      VaultVideoStreamRegistry.shared.closeAll()
    }

    AsyncFunction("listFileNames") { (dirUri: String) throws -> [String] in
      VaultCrypto.listFileNames(at: try fileURL(dirUri))
    }
    .runOnQueue(workerQueue)

    AsyncFunction("listFileSizes") { (dirUri: String) throws -> [String: Any] in
      VaultCrypto.listFileSizes(at: try fileURL(dirUri))
    }
    .runOnQueue(workerQueue)

    AsyncFunction("writeFileAtomic") { (uri: String, data: Data) throws -> Void in
      try VaultCrypto.writeDataAtomic(data, to: try fileURL(uri))
    }
    .runOnQueue(interactiveQueue)

    Function("excludeFromBackup") { (uri: String) throws -> Bool in
      var url = try fileURL(uri)
      var values = URLResourceValues()
      values.isExcludedFromBackup = true
      try url.setResourceValues(values)
      return true
    }

    Function("isExcludedFromBackup") { (uri: String) throws -> Bool in
      let url = try fileURL(uri)
      return try url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup ?? false
    }

    Function("protectFileComplete") { (uri: String) throws -> Bool in
      let url = try fileURL(uri)
      try FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: url.path)
      return true
    }

    AsyncFunction("imageHasLocation") { (uri: String) throws -> Bool in
      try LocationRemover.imageHasLocation(at: try fileURL(uri))
    }
    .runOnQueue(workerQueue)

    AsyncFunction("videoHasLocation") { (uri: String) async throws -> Bool in
      try await LocationRemover.videoHasLocation(at: try fileURL(uri))
    }

    AsyncFunction("removeImageLocation") { (uri: String) throws -> Bool in
      try LocationRemover.removeFromImage(at: try fileURL(uri))
    }
    .runOnQueue(workerQueue)
  }
}

private func securityBootId() -> String {
  // Prefer kern.bootsessionuuid when available; in the iOS app sandbox it is typically blocked,
  // so fall back to kern.boottime (covered by NSPrivacyAccessedAPICategorySystemBootTime 35F9.1),
  // which stays stable across restarts in the same boot and shifts if the wall clock is tampered with.
  var size = 0
  if sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 1 {
    var bytes = [CChar](repeating: 0, count: size + 1)
    let result = bytes.withUnsafeMutableBytes { buffer in
      sysctlbyname("kern.bootsessionuuid", buffer.baseAddress, &size, nil, 0)
    }
    if result == 0 {
      let identifier = String(cString: bytes)
      if !identifier.isEmpty { return identifier }
    }
  }
  var bootTime = timeval()
  var bootSize = MemoryLayout<timeval>.stride
  if sysctlbyname("kern.boottime", &bootTime, &bootSize, nil, 0) == 0, bootTime.tv_sec > 0 {
    return "boottime-\(bootTime.tv_sec)"
  }
  return UUID().uuidString
}

private func fileURL(_ uri: String) throws -> URL {
  if let url = URL(string: uri), url.isFileURL {
    return url
  }
  if uri.hasPrefix("/") {
    return URL(fileURLWithPath: uri)
  }
  throw InvalidFileUriException(uri)
}

private final class Argon2Exception: GenericException<String> {
  override var reason: String {
    "Argon2id failed: \(param)"
  }
}

private final class InvalidFileUriException: GenericException<String> {
  override var reason: String {
    "Not a file URI: \(param)"
  }
}
