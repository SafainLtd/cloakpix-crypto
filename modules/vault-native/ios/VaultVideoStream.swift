import AVFoundation
import CryptoKit
import Darwin
import Foundation
import UniformTypeIdentifiers
#if canImport(ExpoVideo)
import ExpoVideo
#endif

/**
 * Random-access streaming reader for CPX2 / CPX1 encrypted vault videos.
 *
 * Every non-final chunk sits at a fixed offset (`headerSize + index * (1 MiB + 32)`),
 * so AVFoundation can seek and read arbitrary byte ranges directly from the encrypted file
 * in memory without writing a plaintext copy to disk.
 */
internal final class VaultVideoStreamReader {
  let itemId: String
  let ext: String
  let plaintextSize: Int64

  private let fd: Int32
  private let headerSize: Int64
  private let chunkCount: Int
  private let fileKey: SymmetricKey
  private let lock = NSLock()
  private var closed = false
  // Small LRU cache (4 chunks = 4 MiB max) so sequential AVPlayer reads never re-decrypt the same chunk.
  private var cache: [(index: Int, data: Data)] = []
  private let maxCachedChunks = 4

  init(sourceURL: URL, masterKeyData: Data, itemId: String, ext: String) throws {
    let masterKey = try VaultCrypto.symmetricKey(from: masterKeyData)
    let descriptor = Darwin.open(sourceURL.path, O_RDONLY)
    guard descriptor >= 0 else {
      throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .ENOENT)
    }

    do {
      var st = stat()
      guard fstat(descriptor, &st) == 0 else {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
      }
      let encSize = Int64(st.st_size)
      guard encSize >= 36 else {
        throw VaultCryptoException("Truncated Cloakpix file")
      }

      let magic = try Self.preadExact(fd: descriptor, offset: 0, count: 4)
      let resolvedHeaderSize: Int64
      let resolvedKey: SymmetricKey
      if Array(magic) == VaultCrypto.magicCPX2 {
        let lenBytes = try Self.preadExact(fd: descriptor, offset: 4, count: 4)
        let wrappedLen = Int(VaultCrypto.readU32LE(lenBytes))
        guard wrappedLen >= 28 && wrappedLen <= 256 else {
          throw VaultCryptoException("Damaged Cloakpix file")
        }
        let wrapped = try Self.preadExact(fd: descriptor, offset: 8, count: wrappedLen)
        var rawKey = try VaultCrypto.open(wrapped, key: masterKey, context: "item-key:\(itemId)")
        defer { rawKey.resetBytes(in: 0..<rawKey.count) }
        resolvedKey = try VaultCrypto.symmetricKey(from: rawKey)
        resolvedHeaderSize = Int64(8 + wrappedLen)
      } else if Array(magic) == VaultCrypto.magicCPX1 {
        resolvedKey = masterKey
        resolvedHeaderSize = 4
      } else {
        throw VaultCryptoException("Not a Cloakpix file")
      }

      let payload = encSize - resolvedHeaderSize
      guard payload >= 32 else {
        throw VaultCryptoException("Truncated Cloakpix file")
      }
      let stride = Int64(VaultCrypto.chunkStride)
      let chunks = Int((payload + stride - 1) / stride)
      let remainder = payload % stride
      if remainder != 0 && remainder < 32 {
        throw VaultCryptoException("Damaged Cloakpix file")
      }
      let plainSize = payload - Int64(chunks) * Int64(VaultCrypto.chunkOverhead)
      guard plainSize >= 0 else {
        throw VaultCryptoException("Damaged Cloakpix file")
      }

      self.fd = descriptor
      self.headerSize = resolvedHeaderSize
      self.chunkCount = chunks
      self.plaintextSize = plainSize
      self.fileKey = resolvedKey
      self.itemId = itemId
      self.ext = ext
    } catch {
      Darwin.close(descriptor)
      throw error
    }
  }

  deinit {
    close()
  }

  var isClosed: Bool {
    lock.lock()
    defer { lock.unlock() }
    return closed
  }

  func close() {
    lock.lock()
    defer { lock.unlock() }
    if closed { return }
    closed = true
    Darwin.close(fd)
    for i in cache.indices {
      cache[i].data.resetBytes(in: 0..<cache[i].data.count)
    }
    cache.removeAll()
  }

  func read(offset: Int64, length: Int) throws -> Data {
    guard offset >= 0, length > 0, offset < plaintextSize else {
      return Data()
    }
    let toRead = Int(min(Int64(length), plaintextSize - offset))
    var out = Data(capacity: toRead)
    var pos = offset
    var remaining = toRead

    while remaining > 0 {
      let chunkIdx = Int(pos / Int64(VaultCrypto.chunkSize))
      let inChunk = Int(pos % Int64(VaultCrypto.chunkSize))
      let chunkData = try loadChunk(chunkIdx)
      guard inChunk < chunkData.count else { break }
      let take = min(remaining, chunkData.count - inChunk)
      out.append(chunkData.subdata(in: inChunk..<(inChunk + take)))
      pos += Int64(take)
      remaining -= take
    }
    return out
  }

  private func loadChunk(_ index: Int) throws -> Data {
    lock.lock()
    if closed {
      lock.unlock()
      throw VaultCancelledException()
    }
    if let hit = cache.firstIndex(where: { $0.index == index }) {
      let entry = cache.remove(at: hit)
      cache.append(entry)
      lock.unlock()
      return entry.data
    }
    let descriptor = fd
    lock.unlock()

    guard index >= 0 && index < chunkCount else {
      throw VaultCryptoException("Chunk out of range")
    }
    let fileOffset = headerSize + Int64(index) * Int64(VaultCrypto.chunkStride)
    let lenBytes = try Self.preadExact(fd: descriptor, offset: fileOffset, count: 4)
    let sealedLen = Int(VaultCrypto.readU32LE(lenBytes))
    guard sealedLen >= 28 && sealedLen <= VaultCrypto.chunkSize + 28 else {
      throw VaultCryptoException("Damaged Cloakpix file")
    }
    let sealed = try Self.preadExact(fd: descriptor, offset: fileOffset + 4, count: sealedLen)
    let last = index == chunkCount - 1
    let plain = try VaultCrypto.open(sealed, key: fileKey, context: "\(itemId):\(index):\(last ? 1 : 0)")

    lock.lock()
    defer { lock.unlock() }
    if closed {
      throw VaultCancelledException()
    }
    if !cache.contains(where: { $0.index == index }) {
      if cache.count >= maxCachedChunks {
        var evicted = cache.removeFirst()
        evicted.data.resetBytes(in: 0..<evicted.data.count)
      }
      cache.append((index: index, data: plain))
    }
    return plain
  }

  private static func preadExact(fd: Int32, offset: Int64, count: Int) throws -> Data {
    var data = Data(count: count)
    var totalRead = 0
    try data.withUnsafeMutableBytes { raw in
      guard let base = raw.baseAddress else { return }
      while totalRead < count {
        let n = Darwin.pread(fd, base.advanced(by: totalRead), count - totalRead, off_t(offset + Int64(totalRead)))
        if n < 0 {
          if errno == EINTR { continue }
          throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        if n == 0 {
          throw VaultCryptoException("Truncated Cloakpix file")
        }
        totalRead += n
      }
    }
    return data
  }
}

internal final class VaultVideoStreamRegistry {
  static let shared = VaultVideoStreamRegistry()
  static let scheme = "cloakpix-vault"

  private let lock = NSLock()
  private var streams: [String: VaultVideoStreamReader] = [:]

  func openStream(sourceURL: URL, masterKeyData: Data, itemId: String, ext: String) throws -> [String: String] {
    let reader = try VaultVideoStreamReader(sourceURL: sourceURL, masterKeyData: masterKeyData, itemId: itemId, ext: ext)
    let streamId = UUID().uuidString.lowercased()
    lock.lock()
    streams[streamId] = reader
    lock.unlock()
    let cleanExt = ext.trimmingCharacters(in: CharacterSet.alphanumerics.inverted)
    let fileExt = cleanExt.isEmpty ? "mp4" : cleanExt.lowercased()
    return [
      "streamId": streamId,
      "uri": "\(Self.scheme)://\(streamId)/video.\(fileExt)",
    ]
  }

  func reader(for streamId: String) -> VaultVideoStreamReader? {
    lock.lock()
    defer { lock.unlock() }
    return streams[streamId]
  }

  func closeStream(_ streamId: String) {
    lock.lock()
    let removed = streams.removeValue(forKey: streamId)
    lock.unlock()
    removed?.close()
  }

  func closeAll() {
    lock.lock()
    let all = Array(streams.values)
    streams.removeAll()
    lock.unlock()
    for reader in all {
      reader.close()
    }
  }
}

#if canImport(ExpoVideo)
internal final class VaultVideoTransportProvider: VideoAssetTransportProvider {
  static let shared = VaultVideoTransportProvider()

  let identifier = "com.cloakpix.vault-video-stream"
  let priority = 100

  func makeLoadPlan(for source: VideoAssetSourceDescriptor) -> VideoAssetLoadPlan? {
    guard source.url.scheme == VaultVideoStreamRegistry.scheme,
          let streamId = source.url.host,
          VaultVideoStreamRegistry.shared.reader(for: streamId) != nil else {
      return nil
    }
    let ext = source.url.pathExtension
    let delegate = VaultVideoResourceLoaderDelegate(streamId: streamId, ext: ext)
    let queue = DispatchQueue(label: "com.cloakpix.video-stream.\(streamId)", qos: .userInitiated)
    return VideoAssetLoadPlan(
      assetURL: source.url,
      resourceLoaderDelegate: delegate,
      resourceLoaderQueue: queue,
      retainedObjects: [delegate]
    )
  }
}

private final class VaultVideoResourceLoaderDelegate: NSObject, AVAssetResourceLoaderDelegate {
  private let streamId: String
  private let contentType: String
  // Offload data pumping from `resourceLoaderQueue` so `didCancel` and seek requests run immediately
  // even when AVPlayer issues an open-ended request on a multi-gigabyte video.
  private let pumpQueue = DispatchQueue(label: "com.cloakpix.video-stream-pump", qos: .userInitiated, attributes: .concurrent)
  private let cancelLock = NSLock()
  private var cancelledRequests = Set<ObjectIdentifier>()

  init(streamId: String, ext: String) {
    self.streamId = streamId
    if !ext.isEmpty, let utType = UTType(filenameExtension: ext) {
      self.contentType = utType.identifier
    } else {
      self.contentType = UTType.mpeg4Movie.identifier
    }
  }

  private func markCancelled(_ loadingRequest: AVAssetResourceLoadingRequest) {
    cancelLock.lock()
    cancelledRequests.insert(ObjectIdentifier(loadingRequest))
    cancelLock.unlock()
  }

  private func clearCancelled(_ loadingRequest: AVAssetResourceLoadingRequest) {
    cancelLock.lock()
    cancelledRequests.remove(ObjectIdentifier(loadingRequest))
    cancelLock.unlock()
  }

  private func isRequestCancelled(_ loadingRequest: AVAssetResourceLoadingRequest) -> Bool {
    if loadingRequest.isCancelled { return true }
    cancelLock.lock()
    let cancelled = cancelledRequests.contains(ObjectIdentifier(loadingRequest))
    cancelLock.unlock()
    return cancelled
  }

  func resourceLoader(
    _ resourceLoader: AVAssetResourceLoader,
    didCancel loadingRequest: AVAssetResourceLoadingRequest
  ) {
    markCancelled(loadingRequest)
  }

  func resourceLoader(
    _ resourceLoader: AVAssetResourceLoader,
    shouldWaitForLoadingOfRequestedResource loadingRequest: AVAssetResourceLoadingRequest
  ) -> Bool {
    guard let reader = VaultVideoStreamRegistry.shared.reader(for: streamId) else {
      loadingRequest.finishLoading(with: NSError(domain: "com.cloakpix.vault", code: -1))
      return true
    }

    if let info = loadingRequest.contentInformationRequest {
      info.contentType = contentType
      info.contentLength = reader.plaintextSize
      info.isByteRangeAccessSupported = true
    }

    guard let dataRequest = loadingRequest.dataRequest else {
      loadingRequest.finishLoading()
      return true
    }

    let startOffset = dataRequest.currentOffset
    let openEnded = dataRequest.requestsAllDataToEndOfResource
    let requestedLength = openEnded
      ? max(0, reader.plaintextSize - startOffset)
      : Int64(dataRequest.requestedLength)
    let endOffset = min(reader.plaintextSize, startOffset + requestedLength)

    pumpQueue.async { [weak self] in
      defer { self?.clearCancelled(loadingRequest) }
      guard let self else {
        if !loadingRequest.isCancelled {
          loadingRequest.finishLoading(with: NSError(domain: "com.cloakpix.vault", code: -2))
        }
        return
      }
      var cursor = startOffset
      let sliceSize = 256 * 1024
      var bytesSinceYield = 0

      do {
        while cursor < endOffset {
          if self.isRequestCancelled(loadingRequest) || reader.isClosed {
            return
          }
          var delivered = 0
          try autoreleasepool {
            let take = Int(min(Int64(sliceSize), endOffset - cursor))
            let data = try reader.read(offset: cursor, length: take)
            if !data.isEmpty {
              if self.isRequestCancelled(loadingRequest) || reader.isClosed {
                return
              }
              dataRequest.respond(with: data)
              delivered = data.count
            }
          }
          if delivered == 0 { break }
          cursor += Int64(delivered)
          bytesSinceYield += delivered
          // Pace open-ended multi-GB requests gently so AVPlayer can consume buffers and cancel on seek.
          if openEnded && bytesSinceYield >= 1024 * 1024 {
            bytesSinceYield = 0
            Thread.sleep(forTimeInterval: 0.002)
          }
        }
        if !self.isRequestCancelled(loadingRequest) {
          loadingRequest.finishLoading()
        }
      } catch {
        if !self.isRequestCancelled(loadingRequest) {
          loadingRequest.finishLoading(with: error)
        }
      }
    }
    return true
  }
}
#endif
