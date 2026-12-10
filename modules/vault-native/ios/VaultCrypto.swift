import CryptoKit
import ExpoModulesCore
import Foundation
import ImageIO
import UIKit
import UniformTypeIdentifiers

internal final class VaultImageRef: SharedRef<UIImage> {
  override var nativeRefType: String {
    "image"
  }

  override func getAdditionalMemoryPressure() -> Int {
    guard let cgImage = ref.cgImage else {
      return 0
    }
    return cgImage.bytesPerRow * cgImage.height
  }
}

internal final class VaultCancellation {
  static let shared = VaultCancellation()

  private let lock = NSLock()
  private var epoch: UInt64 = 0
  private var cancelled: [String] = []
  private var cancelledSet: Set<String> = []
  private let limit = 256

  func currentEpoch() -> UInt64 {
    lock.lock()
    defer { lock.unlock() }
    return epoch
  }

  func cancelAll() {
    lock.lock()
    epoch &+= 1
    lock.unlock()
  }

  func cancel(_ opId: String) {
    lock.lock()
    defer { lock.unlock() }
    if cancelledSet.insert(opId).inserted {
      cancelled.append(opId)
      if cancelled.count > limit {
        let removed = cancelled.removeFirst()
        cancelledSet.remove(removed)
      }
    }
  }

  func isCancelled(_ opId: String?, since startEpoch: UInt64? = nil) -> Bool {
    lock.lock()
    defer { lock.unlock() }
    if let startEpoch, epoch != startEpoch { return true }
    guard let opId, !opId.isEmpty else { return false }
    return cancelledSet.contains(opId)
  }

  func clear(_ opId: String?) {
    guard let opId, !opId.isEmpty else { return }
    lock.lock()
    defer { lock.unlock() }
    if cancelledSet.remove(opId) != nil {
      cancelled.removeAll { $0 == opId }
    }
  }
}

internal enum VaultCrypto {
  static let chunkSize = 1024 * 1024
  static let chunkOverhead = 32 // 4-byte length + 12-byte nonce + 16-byte GCM tag
  static let chunkStride = chunkSize + chunkOverhead
  static let magicCPX2: [UInt8] = [0x43, 0x50, 0x58, 0x32] // "CPX2"
  static let magicCPX1: [UInt8] = [0x43, 0x50, 0x58, 0x31] // "CPX1"
  static let magicCPT2: [UInt8] = [0x43, 0x50, 0x54, 0x32] // "CPT2"

  static func u32LE(_ value: UInt32) -> Data {
    var le = value.littleEndian
    return Data(bytes: &le, count: 4)
  }

  static func readU32LE(_ data: Data, at offset: Int = 0) -> UInt32 {
    let b0 = UInt32(data[data.startIndex + offset])
    let b1 = UInt32(data[data.startIndex + offset + 1]) << 8
    let b2 = UInt32(data[data.startIndex + offset + 2]) << 16
    let b3 = UInt32(data[data.startIndex + offset + 3]) << 24
    return b0 | b1 | b2 | b3
  }

  static func randomBytes(_ count: Int) throws -> Data {
    var data = Data(count: count)
    let status = data.withUnsafeMutableBytes { buf in
      SecRandomCopyBytes(kSecRandomDefault, count, buf.baseAddress!)
    }
    guard status == errSecSuccess else {
      throw VaultCryptoException("Failed to generate random bytes")
    }
    return data
  }

  static func symmetricKey(from keyData: Data) throws -> SymmetricKey {
    guard keyData.count == 32 else {
      throw VaultCryptoException("Invalid AES-256 key length")
    }
    return SymmetricKey(data: keyData)
  }

  static func seal(_ plaintext: Data, key: SymmetricKey, context: String) throws -> Data {
    let sealed = try AES.GCM.seal(plaintext, using: key, authenticating: Data(context.utf8))
    guard let combined = sealed.combined else {
      throw VaultCryptoException("AES-GCM seal failed")
    }
    return combined
  }

  static func open(_ combined: Data, key: SymmetricKey, context: String) throws -> Data {
    guard combined.count >= 28 else {
      throw VaultCryptoException("Ciphertext too short")
    }
    let box = try AES.GCM.SealedBox(combined: combined)
    return try AES.GCM.open(box, using: key, authenticating: Data(context.utf8))
  }

  static func sealBytes(_ plaintext: Data, keyData: Data, context: String) throws -> Data {
    let key = try symmetricKey(from: keyData)
    return try seal(plaintext, key: key, context: context)
  }

  static func openBytes(_ combined: Data, keyData: Data, context: String) throws -> Data {
    let key = try symmetricKey(from: keyData)
    return try open(combined, key: key, context: context)
  }

  static func writeDataAtomic(_ data: Data, to url: URL) throws {
    let dir = url.deletingLastPathComponent()
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let tmp = dir.appendingPathComponent(".\(url.lastPathComponent).tmp-\(UUID().uuidString)")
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

  static func encryptFile(
    sourceURL: URL,
    destURL: URL,
    masterKeyData: Data,
    itemId: String,
    itemKeyData: Data?,
    wrappedKeyData: Data?,
    opId: String?
  ) throws -> Int64 {
    let startEpoch = VaultCancellation.shared.currentEpoch()
    defer { VaultCancellation.shared.clear(opId) }
    if VaultCancellation.shared.isCancelled(opId, since: startEpoch) {
      throw VaultCancelledException()
    }

    let masterKey = try symmetricKey(from: masterKeyData)
    var rawItemKey: Data
    let wrappedKey: Data
    if let providedKey = itemKeyData, let providedWrapped = wrappedKeyData {
      guard providedKey.count == 32 else { throw VaultCryptoException("Invalid item key length") }
      rawItemKey = providedKey
      wrappedKey = providedWrapped
    } else {
      rawItemKey = try randomBytes(32)
      wrappedKey = try seal(rawItemKey, key: masterKey, context: "item-key:\(itemId)")
    }
    defer {
      rawItemKey.resetBytes(in: 0..<rawItemKey.count)
    }
    let itemKey = SymmetricKey(data: rawItemKey)

    let attrs = try FileManager.default.attributesOfItem(atPath: sourceURL.path)
    let totalSize = (attrs[.size] as? NSNumber)?.int64Value ?? 0

    let destDir = destURL.deletingLastPathComponent()
    try FileManager.default.createDirectory(at: destDir, withIntermediateDirectories: true)
    let tmp = destDir.appendingPathComponent(".tmp-\(itemId)-\(UUID().uuidString)")
    FileManager.default.createFile(atPath: tmp.path, contents: nil)

    let input = try FileHandle(forReadingFrom: sourceURL)
    let output = try FileHandle(forWritingTo: tmp)
    var outputClosed = false

    do {
      var header = Data(capacity: 8 + wrappedKey.count)
      header.append(contentsOf: magicCPX2)
      header.append(u32LE(UInt32(wrappedKey.count)))
      header.append(wrappedKey)
      try output.write(contentsOf: header)

      var offset: Int64 = 0
      var index = 0
      repeat {
        if VaultCancellation.shared.isCancelled(opId, since: startEpoch) {
          throw VaultCancelledException()
        }
        try autoreleasepool {
          let chunk = try input.read(upToCount: chunkSize) ?? Data()
          // The source holds fewer bytes than its size said (it shrank, or a copy was cut short): stop rather than
          // seal empty chunks for ever.
          if chunk.isEmpty && offset < totalSize {
            throw VaultCryptoException("Source ended early")
          }
          offset += Int64(chunk.count)
          let last = offset >= totalSize
          let sealed = try seal(chunk, key: itemKey, context: "\(itemId):\(index):\(last ? 1 : 0)")
          try output.write(contentsOf: u32LE(UInt32(sealed.count)))
          try output.write(contentsOf: sealed)
        }
        index += 1
      } while offset < totalSize

      if VaultCancellation.shared.isCancelled(opId, since: startEpoch) {
        throw VaultCancelledException()
      }
      try output.synchronize()
      try output.close()
      outputClosed = true
      try? input.close()

      if rename(tmp.path, destURL.path) != 0 {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
      }
      // The plaintext bytes actually read and sealed, not the size stat reported before reading.
      return offset
    } catch {
      if !outputClosed { try? output.close() }
      try? input.close()
      try? FileManager.default.removeItem(at: tmp)
      throw error
    }
  }

  static func decryptFile(
    sourceURL: URL,
    destURL: URL,
    masterKeyData: Data,
    itemId: String,
    opId: String?
  ) throws {
    let startEpoch = VaultCancellation.shared.currentEpoch()
    defer { VaultCancellation.shared.clear(opId) }
    if VaultCancellation.shared.isCancelled(opId, since: startEpoch) {
      throw VaultCancelledException()
    }

    let masterKey = try symmetricKey(from: masterKeyData)
    let attrs = try FileManager.default.attributesOfItem(atPath: sourceURL.path)
    let totalSize = (attrs[.size] as? NSNumber)?.int64Value ?? 0

    let destDir = destURL.deletingLastPathComponent()
    try FileManager.default.createDirectory(at: destDir, withIntermediateDirectories: true)
    FileManager.default.createFile(
      atPath: destURL.path,
      contents: nil,
      attributes: [.protectionKey: FileProtectionType.complete]
    )

    let input = try FileHandle(forReadingFrom: sourceURL)
    let output = try FileHandle(forWritingTo: destURL)
    var outputClosed = false

    do {
      guard let magic = try input.read(upToCount: 4), magic.count == 4 else {
        throw VaultCryptoException("Not a Cloakpix file")
      }
      var offset: Int64 = 4
      let fileKey: SymmetricKey
      if Array(magic) == magicCPX2 {
        guard let lenBytes = try input.read(upToCount: 4), lenBytes.count == 4 else {
          throw VaultCryptoException("Truncated Cloakpix file")
        }
        offset += 4
        let wrappedLen = Int(readU32LE(lenBytes))
        guard wrappedLen >= 28 && wrappedLen <= 256 else {
          throw VaultCryptoException("Damaged Cloakpix file")
        }
        guard let wrapped = try input.read(upToCount: wrappedLen), wrapped.count == wrappedLen else {
          throw VaultCryptoException("Truncated Cloakpix file")
        }
        offset += Int64(wrappedLen)
        var rawKey = try open(wrapped, key: masterKey, context: "item-key:\(itemId)")
        defer { rawKey.resetBytes(in: 0..<rawKey.count) }
        fileKey = try symmetricKey(from: rawKey)
      } else if Array(magic) == magicCPX1 {
        fileKey = masterKey
      } else {
        throw VaultCryptoException("Not a Cloakpix file")
      }

      var index = 0
      while offset < totalSize {
        if VaultCancellation.shared.isCancelled(opId, since: startEpoch) {
          throw VaultCancelledException()
        }
        try autoreleasepool {
          guard let lenBytes = try input.read(upToCount: 4), lenBytes.count == 4 else {
            throw VaultCryptoException("Truncated Cloakpix file")
          }
          offset += 4
          let length = Int(readU32LE(lenBytes))
          guard length >= 28 && length <= chunkSize + 28 else {
            throw VaultCryptoException("Damaged Cloakpix file")
          }
          guard let sealed = try input.read(upToCount: length), sealed.count == length else {
            throw VaultCryptoException("Truncated Cloakpix file")
          }
          offset += Int64(length)
          let last = offset >= totalSize
          let plain = try open(sealed, key: fileKey, context: "\(itemId):\(index):\(last ? 1 : 0)")
          if !plain.isEmpty {
            try output.write(contentsOf: plain)
          }
        }
        index += 1
      }
      guard index > 0 else {
        throw VaultCryptoException("Truncated Cloakpix file")
      }
      if VaultCancellation.shared.isCancelled(opId, since: startEpoch) {
        throw VaultCancelledException()
      }

      try output.close()
      outputClosed = true
      try? input.close()
    } catch {
      if !outputClosed { try? output.close() }
      try? input.close()
      try? FileManager.default.removeItem(at: destURL)
      throw error
    }
  }

  /**
   Reads a CPX2 item file back without writing anything, and throws unless it holds exactly `plainSize` plaintext
   bytes that open with the item's own key:
   1. the wrapped key at its start opens with the master key for `itemId` (a file belonging to another item doesn't);
   2. the file's length is exactly what `plainSize` bytes make in 1 MB chunks (a missing, extra or short chunk fails);
   3. every chunk (`full`), or only the first and the last, opens with its position and last-chunk flag.
   Plaintext is zeroed after each chunk. CPX1 files never pass.
   */
  static func checkFile(
    sourceURL: URL,
    masterKeyData: Data,
    itemId: String,
    plainSize: Int64,
    full: Bool,
    opId: String?
  ) throws {
    let startEpoch = VaultCancellation.shared.currentEpoch()
    defer { VaultCancellation.shared.clear(opId) }
    if VaultCancellation.shared.isCancelled(opId, since: startEpoch) {
      throw VaultCancelledException()
    }
    guard plainSize >= 0 else {
      throw VaultCryptoException("Damaged Cloakpix file")
    }

    let masterKey = try symmetricKey(from: masterKeyData)
    let attrs = try FileManager.default.attributesOfItem(atPath: sourceURL.path)
    let fileSize = (attrs[.size] as? NSNumber)?.int64Value ?? -1

    let input = try FileHandle(forReadingFrom: sourceURL)
    defer { try? input.close() }

    guard let magic = try input.read(upToCount: 4), magic.count == 4, Array(magic) == magicCPX2 else {
      throw VaultCryptoException("Not a Cloakpix file")
    }
    guard let lenBytes = try input.read(upToCount: 4), lenBytes.count == 4 else {
      throw VaultCryptoException("Truncated Cloakpix file")
    }
    let wrappedLen = Int(readU32LE(lenBytes))
    guard wrappedLen >= 28 && wrappedLen <= 256 else {
      throw VaultCryptoException("Damaged Cloakpix file")
    }
    guard let wrapped = try input.read(upToCount: wrappedLen), wrapped.count == wrappedLen else {
      throw VaultCryptoException("Truncated Cloakpix file")
    }
    var rawKey = try open(wrapped, key: masterKey, context: "item-key:\(itemId)")
    defer { rawKey.resetBytes(in: 0..<rawKey.count) }
    let fileKey = try symmetricKey(from: rawKey)

    let chunk = Int64(chunkSize)
    let count = max(Int64(1), (plainSize + chunk - 1) / chunk)
    let lastPlain = plainSize - (count - 1) * chunk
    let header = Int64(8 + wrappedLen)
    let expected = header + (count - 1) * Int64(chunkStride) + lastPlain + Int64(chunkOverhead)
    guard fileSize == expected else {
      throw VaultCryptoException("Damaged Cloakpix file")
    }

    let indices: [Int64] = full ? Array(0..<count) : (count == 1 ? [0] : [0, count - 1])
    for index in indices {
      if VaultCancellation.shared.isCancelled(opId, since: startEpoch) {
        throw VaultCancelledException()
      }
      try autoreleasepool {
        let last = index == count - 1
        let plainLength = Int(last ? lastPlain : chunk)
        try input.seek(toOffset: UInt64(header + index * Int64(chunkStride)))
        guard let chunkLen = try input.read(upToCount: 4), chunkLen.count == 4 else {
          throw VaultCryptoException("Truncated Cloakpix file")
        }
        guard Int(readU32LE(chunkLen)) == plainLength + 28 else {
          throw VaultCryptoException("Damaged Cloakpix file")
        }
        guard let sealed = try input.read(upToCount: plainLength + 28), sealed.count == plainLength + 28 else {
          throw VaultCryptoException("Truncated Cloakpix file")
        }
        var plain = try open(sealed, key: fileKey, context: "\(itemId):\(index):\(last ? 1 : 0)")
        defer { plain.resetBytes(in: 0..<plain.count) }
        guard plain.count == plainLength else {
          throw VaultCryptoException("Damaged Cloakpix file")
        }
      }
    }
    if VaultCancellation.shared.isCancelled(opId, since: startEpoch) {
      throw VaultCancelledException()
    }
  }

  static func createEncryptedThumbnail(
    sourceURL: URL,
    destURL: URL,
    masterKeyData: Data,
    itemId: String,
    itemKeyData: Data,
    wrappedKeyData: Data,
    maxShortSide: Int,
    quality: Double
  ) throws -> Bool {
    guard let source = CGImageSourceCreateWithURL(sourceURL as CFURL, nil) else {
      return false
    }
    // Compute maxPixelSize so the short side is at least maxShortSide (capped at 2048 px).
    var maxPixelSize = min(2048, maxShortSide * 2)
    if let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
       let w = props[kCGImagePropertyPixelWidth] as? CGFloat,
       let h = props[kCGImagePropertyPixelHeight] as? CGFloat,
       w > 0, h > 0 {
      let shortSide = min(w, h)
      let longSide = max(w, h)
      maxPixelSize = min(2048, Int(ceil(CGFloat(maxShortSide) * (longSide / shortSide))))
    }

    let thumbOptions: [CFString: Any] = [
      kCGImageSourceCreateThumbnailFromImageAlways: true,
      kCGImageSourceThumbnailMaxPixelSize: max(maxShortSide, maxPixelSize),
      kCGImageSourceCreateThumbnailWithTransform: true,
    ]
    guard let cgImage = CGImageSourceCreateThumbnailAtIndex(source, 0, thumbOptions as CFDictionary) else {
      return false
    }

    let jpegData = NSMutableData()
    guard let dest = CGImageDestinationCreateWithData(jpegData, UTType.jpeg.identifier as CFString, 1, nil) else {
      return false
    }
    let encodeOptions: [CFString: Any] = [
      kCGImageDestinationLossyCompressionQuality: quality,
    ]
    CGImageDestinationAddImage(dest, cgImage, encodeOptions as CFDictionary)
    guard CGImageDestinationFinalize(dest) else {
      return false
    }

    let itemKey = try symmetricKey(from: itemKeyData)
    let sealed = try seal(jpegData as Data, key: itemKey, context: "thumb:\(itemId)")
    var payload = Data(capacity: 8 + wrappedKeyData.count + sealed.count)
    payload.append(contentsOf: magicCPT2)
    payload.append(u32LE(UInt32(wrappedKeyData.count)))
    payload.append(wrappedKeyData)
    payload.append(sealed)
    try writeDataAtomic(payload, to: destURL)
    return true
  }

  /**
   Decrypts a CPT2/CPT1 thumbnail into a decoded image. With `maxShortSide` above 0, a JPEG whose short side is
   longer than that is decoded with its short side at `maxShortSide` pixels, or one more (ImageIO downsampling sizes
   the long side); one already that small or smaller, or with `maxShortSide` 0, is decoded as stored. Never scaled up.
   */
  static func decryptThumbnailImage(
    sourceURL: URL,
    masterKeyData: Data,
    itemId: String,
    maxShortSide: Int = 0
  ) throws -> VaultImageRef? {
    guard FileManager.default.fileExists(atPath: sourceURL.path) else {
      return nil
    }
    let masterKey = try symmetricKey(from: masterKeyData)
    let bytes = try Data(contentsOf: sourceURL)
    let jpegData: Data
    if bytes.count >= 8, Array(bytes.prefix(4)) == magicCPT2 {
      let wrappedLen = Int(readU32LE(bytes, at: 4))
      var openedThumb: Data? = nil
      if wrappedLen >= 28 && wrappedLen <= 256 && 8 + wrappedLen < bytes.count,
         var rawKey = try? open(bytes.subdata(in: 8..<(8 + wrappedLen)), key: masterKey, context: "item-key:\(itemId)"),
         rawKey.count == 32 {
        defer { rawKey.resetBytes(in: 0..<rawKey.count) }
        openedThumb = try? open(bytes.subdata(in: (8 + wrappedLen)..<bytes.count), key: SymmetricKey(data: rawKey), context: "thumb:\(itemId)")
      }
      if let opened = openedThumb {
        jpegData = opened
      } else {
        // Legacy thumbnail whose random nonce happened to start with "CPT2".
        jpegData = try open(bytes, key: masterKey, context: "thumb:\(itemId)")
      }
    } else {
      jpegData = try open(bytes, key: masterKey, context: "thumb:\(itemId)")
    }

    if maxShortSide > 0, let image = downsampledThumbnail(jpegData, maxShortSide: maxShortSide) {
      return VaultImageRef(image)
    }
    guard let image = UIImage(data: jpegData) else {
      throw VaultCryptoException("Failed to decode thumbnail image")
    }
    // UIImage(data:) only reads the JPEG's header: the pixels are decoded when the image is first drawn, on the
    // main thread, while the grid scrolls. Decode them here, on this background queue, instead.
    return VaultImageRef(image.preparingForDisplay() ?? image)
  }

  /// Decodes a JPEG with its short side at `maxShortSide` pixels, on the calling (background) queue. ImageIO takes the
  /// long side's size, rounded up here, so the short side can come out one pixel over, never under. Nil when the
  /// JPEG's short side is already `maxShortSide` or less, or ImageIO can't read it: the caller decodes it as stored.
  private static func downsampledThumbnail(_ data: Data, maxShortSide: Int) -> UIImage? {
    guard let source = CGImageSourceCreateWithData(data as CFData, [kCGImageSourceShouldCache: false] as CFDictionary),
          let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
          let w = props[kCGImagePropertyPixelWidth] as? CGFloat,
          let h = props[kCGImagePropertyPixelHeight] as? CGFloat,
          w > 0, h > 0, CGFloat(maxShortSide) < min(w, h) else {
      return nil
    }
    let maxPixel = Int(ceil(CGFloat(maxShortSide) * max(w, h) / min(w, h)))
    let options: [CFString: Any] = [
      kCGImageSourceCreateThumbnailFromImageAlways: true,
      kCGImageSourceThumbnailMaxPixelSize: maxPixel,
      kCGImageSourceCreateThumbnailWithTransform: true,
      // Decode the pixels now, on this queue, not on the main thread when the image is first drawn.
      kCGImageSourceShouldCacheImmediately: true,
    ]
    guard let cgImage = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary) else {
      return nil
    }
    return UIImage(cgImage: cgImage)
  }

  static func listFileNames(at dirURL: URL) -> [String] {
    (try? FileManager.default.contentsOfDirectory(atPath: dirURL.path)) ?? []
  }

  /// A folder's files with their sizes, and its subfolders, read in one call. A backup of a big vault needs every
  /// file's size; asking for each from JavaScript was tens of thousands of calls on the JS thread.
  static func listFileSizes(at dirURL: URL) -> [String: Any] {
    let keys: Set<URLResourceKey> = [.isDirectoryKey, .fileSizeKey]
    var names: [String] = []
    var sizes: [Double] = []
    var dirs: [String] = []
    let urls = (try? FileManager.default.contentsOfDirectory(at: dirURL, includingPropertiesForKeys: Array(keys), options: [])) ?? []
    names.reserveCapacity(urls.count)
    sizes.reserveCapacity(urls.count)
    for url in urls {
      guard let values = try? url.resourceValues(forKeys: keys) else { continue }
      if values.isDirectory == true {
        dirs.append(url.lastPathComponent)
      } else {
        names.append(url.lastPathComponent)
        sizes.append(Double(values.fileSize ?? 0))
      }
    }
    return ["names": names, "sizes": sizes, "dirs": dirs]
  }

  static func deviceThermalAndPower() -> [String: Bool] {
    let info = ProcessInfo.processInfo
    let thermal = info.thermalState
    return [
      "lowPowerMode": info.isLowPowerModeEnabled,
      "thermalBlocked": thermal == .serious || thermal == .critical,
    ]
  }
}

internal final class VaultCryptoException: GenericException<String> {
  override var reason: String { param }
}

internal final class VaultCancelledException: Exception {
  override var code: String { "ERR_CANCELLED" }
  override var reason: String { "Operation cancelled" }
}
