import ExpoModulesCore
import Foundation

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

  public func definition() -> ModuleDefinition {
    Name("VaultNative")

    AsyncFunction("argon2id") { (password: Data, salt: Data, iterations: Int, memoryKiB: Int, parallelism: Int, length: Int) throws -> Data in
      guard iterations > 0, memoryKiB >= 8 * parallelism, parallelism > 0, length >= 16 else {
        throw Argon2Exception("invalid parameters")
      }
      var output = Data(count: length)
      let status = output.withUnsafeMutableBytes { out in
        password.withUnsafeBytes { pwd in
          salt.withUnsafeBytes { saltBytes in
            argon2id_hash_raw(
              UInt32(iterations), UInt32(memoryKiB), UInt32(parallelism),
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
