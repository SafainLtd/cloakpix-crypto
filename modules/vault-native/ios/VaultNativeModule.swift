import ExpoModulesCore
import Foundation
import Darwin

/**
 Native pieces of the vault that JS can't do well:

 - `argon2id`: the passcode key derivation (src/core/crypto/keys.ts), using the reference Argon2
   C code in ../cpp/argon2. Each lane runs on its own thread.
 - `hardwareKeyLevel` / `hardwareKeyMix`: the passcode's Secure Enclave step (HardwareKey.swift).
 - `excludeFromBackup`: keeps the vault's folders out of iCloud and computer backups. The files
   are useless without this phone's device secret, so backing them up only costs iCloud space and
   leaves a vault on a restored phone that can't be opened.
 - `imageHasLocation` / `videoHasLocation` / `removeImageLocation`: location in copies leaving the
   vault (LocationRemover.swift).
 */
public class VaultNativeModule: Module {
  // Its own serial queue: Expo's default AsyncFunction queue is shared by every module, and a run here
  // can take up to a second. Serial also means two unlock attempts never hold 2 × 128 MiB at once.
  private let argon2Queue = DispatchQueue(label: "com.cloakpix.argon2", qos: .userInitiated)
  // Serial, so two calls never both make the hardware key.
  private let hardwareKeyQueue = DispatchQueue(label: "com.cloakpix.hardware-key", qos: .userInitiated)
  private let clockBootId = securityBootId()
  private let clockTimebase: mach_timebase_info_data_t = {
    var info = mach_timebase_info_data_t()
    mach_timebase_info(&info)
    return info
  }()

  public func definition() -> ModuleDefinition {
    Name("VaultNative")

    Function("securityClock") { () -> [String: Any] in
      // Unlike wall time (or mach_absolute_time), this includes time spent asleep.
      let milliseconds = Double(mach_continuous_time()) * Double(self.clockTimebase.numer) / Double(self.clockTimebase.denom) / 1_000_000
      return ["uptimeMs": milliseconds, "bootId": self.clockBootId]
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

    AsyncFunction("hardwareKeyMix") { (input: Data) throws -> Data in
      guard input.count >= 32 else { throw HardwareKeyException("input too short") }
      return try HardwareKey.mix(input)
    }
    .runOnQueue(hardwareKeyQueue)

    AsyncFunction("deleteHardwareKey") { () throws -> Void in
      try HardwareKey.delete()
    }
    .runOnQueue(hardwareKeyQueue)

    AsyncFunction("writeFileAtomic") { (uri: String, data: Data) throws -> Void in
      let url = try fileURL(uri)
      let tmp = url.deletingLastPathComponent().appendingPathComponent(".\(url.lastPathComponent).tmp-\(UUID().uuidString)")
      do {
        try data.write(to: tmp)
        if let handle = try? FileHandle(forWritingTo: tmp) {
          defer { try? handle.close() }
          try? handle.synchronize()
        }
        if rename(tmp.path, url.path) != 0 {
          throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
      } catch {
        try? FileManager.default.removeItem(at: tmp)
        throw error
      }
    }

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

    AsyncFunction("videoHasLocation") { (uri: String) async throws -> Bool in
      try await LocationRemover.videoHasLocation(at: try fileURL(uri))
    }

    AsyncFunction("removeImageLocation") { (uri: String) throws -> Bool in
      try LocationRemover.removeFromImage(at: try fileURL(uri))
    }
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
