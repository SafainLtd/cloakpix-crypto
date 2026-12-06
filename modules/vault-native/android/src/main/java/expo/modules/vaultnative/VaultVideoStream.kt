package expo.modules.vaultnative

import android.content.Context
import android.os.Build
import expo.modules.kotlin.exception.CodedException
import java.io.File
import java.io.RandomAccessFile
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.spec.SecretKeySpec
import kotlin.math.min

/**
 * Random-access streaming reader for CPX2 / CPX1 encrypted vault videos on Android.
 * Paired with VaultVideoProvider (StorageManager.openProxyFileDescriptor) so ExoPlayer streams
 * and seeks directly from encrypted chunks in memory with zero plaintext written to disk.
 */
internal class VaultVideoStreamReader(
  source: File,
  masterKeyBytes: ByteArray,
  val itemId: String,
  val ext: String
) {
  val plaintextSize: Long

  private val raf: RandomAccessFile
  private val headerSize: Long
  private val chunkCount: Int
  private val fileKey: SecretKeySpec
  private val lock = Any()
  @Volatile private var closed = false
  private val cache = ArrayList<Pair<Int, ByteArray>>(4)
  private val maxCachedChunks = 4

  init {
    val masterKey = VaultCrypto.keySpec(masterKeyBytes)
    val file = RandomAccessFile(source, "r")
    try {
      val encSize = file.length()
      if (encSize < 36) throw CodedException("ERR_CRYPTO", "Truncated Cloakpix file", null)
      val magic = ByteArray(4)
      file.readFully(magic)
      val resolvedHeaderSize: Long
      val resolvedKey: SecretKeySpec
      when {
        magic.contentEquals(VaultCrypto.MAGIC_CPX2) -> {
          val lenBytes = ByteArray(4)
          file.readFully(lenBytes)
          val wrappedLen = VaultCrypto.readU32LE(lenBytes).toInt()
          if (wrappedLen < 28 || wrappedLen > 256) {
            throw CodedException("ERR_CRYPTO", "Damaged Cloakpix file", null)
          }
          val wrapped = ByteArray(wrappedLen)
          file.readFully(wrapped)
          val rawKey = VaultCrypto.open(wrapped, masterKey, "item-key:$itemId")
          resolvedKey = try {
            VaultCrypto.keySpec(rawKey)
          } finally {
            rawKey.fill(0)
          }
          resolvedHeaderSize = 8L + wrappedLen.toLong()
        }
        magic.contentEquals(VaultCrypto.MAGIC_CPX1) -> {
          resolvedKey = masterKey
          resolvedHeaderSize = 4L
        }
        else -> throw CodedException("ERR_CRYPTO", "Not a Cloakpix file", null)
      }

      val payload = encSize - resolvedHeaderSize
      if (payload < 32) throw CodedException("ERR_CRYPTO", "Truncated Cloakpix file", null)
      val stride = VaultCrypto.CHUNK_STRIDE.toLong()
      val chunks = ((payload + stride - 1) / stride).toInt()
      val remainder = payload % stride
      if (remainder != 0L && remainder < 32L) {
        throw CodedException("ERR_CRYPTO", "Damaged Cloakpix file", null)
      }
      val plainSize = payload - chunks.toLong() * VaultCrypto.CHUNK_OVERHEAD.toLong()
      if (plainSize < 0) throw CodedException("ERR_CRYPTO", "Damaged Cloakpix file", null)

      raf = file
      headerSize = resolvedHeaderSize
      chunkCount = chunks
      plaintextSize = plainSize
      fileKey = resolvedKey
    } catch (e: Exception) {
      try { file.close() } catch (_: Exception) {}
      throw e
    }
  }

  fun close() {
    synchronized(lock) {
      if (closed) return
      closed = true
      try { raf.close() } catch (_: Exception) {}
      for ((_, data) in cache) {
        data.fill(0)
      }
      cache.clear()
    }
  }

  fun readInto(offset: Long, size: Int, dest: ByteArray): Int {
    if (closed) return 0
    if (offset < 0 || size <= 0 || offset >= plaintextSize) return 0
    val toRead = min(size.toLong(), plaintextSize - offset).toInt()
    var pos = offset
    var written = 0
    while (written < toRead) {
      val chunkIdx = (pos / VaultCrypto.CHUNK_SIZE.toLong()).toInt()
      val inChunk = (pos % VaultCrypto.CHUNK_SIZE.toLong()).toInt()
      val chunkData = loadChunk(chunkIdx)
      if (inChunk >= chunkData.size) break
      val take = min(toRead - written, chunkData.size - inChunk)
      System.arraycopy(chunkData, inChunk, dest, written, take)
      pos += take.toLong()
      written += take
    }
    return written
  }

  private fun loadChunk(index: Int): ByteArray {
    synchronized(lock) {
      if (closed) throw IllegalStateException("Stream closed")
      val existingIdx = cache.indexOfFirst { it.first == index }
      if (existingIdx >= 0) {
        val entry = cache.removeAt(existingIdx)
        cache.add(entry)
        return entry.second
      }
      if (index < 0 || index >= chunkCount) throw IllegalArgumentException("Chunk out of range")
      val fileOffset = headerSize + index.toLong() * VaultCrypto.CHUNK_STRIDE.toLong()
      raf.seek(fileOffset)
      val lenBytes = ByteArray(4)
      raf.readFully(lenBytes)
      val sealedLen = VaultCrypto.readU32LE(lenBytes).toInt()
      if (sealedLen < 28 || sealedLen > VaultCrypto.CHUNK_SIZE + 28) {
        throw IllegalStateException("Damaged Cloakpix file")
      }
      val sealed = ByteArray(sealedLen)
      raf.readFully(sealed)
      val last = index == chunkCount - 1
      val plain = VaultCrypto.open(sealed, fileKey, "$itemId:$index:${if (last) 1 else 0}")
      if (cache.size >= maxCachedChunks) {
        cache.removeAt(0).second.fill(0)
      }
      cache.add(index to plain)
      return plain
    }
  }
}

internal object VaultVideoStreamRegistry {
  private val streams = ConcurrentHashMap<String, VaultVideoStreamReader>()

  fun openStream(
    context: Context,
    source: File,
    masterKeyBytes: ByteArray,
    itemId: String,
    ext: String
  ): Map<String, String>? {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return null
    val cleanExt = ext.filter { it.isLetterOrDigit() }.lowercase().ifEmpty { "mp4" }
    val reader = VaultVideoStreamReader(source, masterKeyBytes, itemId, cleanExt)
    val streamId = UUID.randomUUID().toString().lowercase()
    streams[streamId] = reader
    return mapOf(
      "streamId" to streamId,
      "uri" to "content://${context.packageName}.vault-video/$streamId/video.$cleanExt"
    )
  }

  fun reader(streamId: String): VaultVideoStreamReader? = streams[streamId]

  fun closeStream(streamId: String) {
    streams.remove(streamId)?.close()
  }

  fun closeAll() {
    val all = ArrayList(streams.values)
    streams.clear()
    for (reader in all) {
      reader.close()
    }
  }
}
