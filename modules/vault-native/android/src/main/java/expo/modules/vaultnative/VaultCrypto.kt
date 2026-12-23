package expo.modules.vaultnative

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.os.Build
import android.os.PowerManager
import androidx.exifinterface.media.ExifInterface
import expo.modules.kotlin.AppContext
import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.sharedobjects.SharedRef
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.SecureRandom
import java.util.Collections
import java.util.LinkedHashSet
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt

class VaultImageRef(ref: Bitmap, appContext: AppContext) : SharedRef<Bitmap>(ref, appContext) {
  override val nativeRefType: String = "image"

  // Passed to expo-image as a view prop: a release from JS waits until view updates already queued have been applied,
  // so a prop update that still names this ref doesn't find it gone.
  override val releasesAfterPendingViewUpdates: Boolean = true

  override fun getAdditionalMemoryPressure(): Int {
    return ref.allocationByteCount
  }
}

internal object VaultCancellation {
  private const val LIMIT = 256
  private val lock = Any()
  private var epoch = 0L
  private val cancelled = LinkedHashSet<String>()

  fun currentEpoch(): Long {
    synchronized(lock) { return epoch }
  }

  fun cancelAll() {
    synchronized(lock) { epoch++ }
  }

  fun cancel(opId: String) {
    if (opId.isEmpty()) return
    synchronized(lock) {
      cancelled.add(opId)
      if (cancelled.size > LIMIT) {
        val it = cancelled.iterator()
        if (it.hasNext()) {
          it.next()
          it.remove()
        }
      }
    }
  }

  fun isCancelled(opId: String?, sinceEpoch: Long? = null): Boolean {
    synchronized(lock) {
      if (sinceEpoch != null && epoch != sinceEpoch) return true
      if (opId.isNullOrEmpty()) return false
      return cancelled.contains(opId)
    }
  }

  fun clear(opId: String?) {
    if (opId.isNullOrEmpty()) return
    synchronized(lock) {
      cancelled.remove(opId)
    }
  }
}

internal object VaultCrypto {
  const val CHUNK_SIZE = 1024 * 1024
  const val CHUNK_OVERHEAD = 32 // 4-byte length + 12-byte nonce + 16-byte GCM tag
  const val CHUNK_STRIDE = CHUNK_SIZE + CHUNK_OVERHEAD
  private const val NONCE_LEN = 12
  private const val TAG_BITS = 128
  private const val TAG_LEN = 16

  val MAGIC_CPX2 = byteArrayOf(0x43, 0x50, 0x58, 0x32) // "CPX2"
  val MAGIC_CPX1 = byteArrayOf(0x43, 0x50, 0x58, 0x31) // "CPX1"
  val MAGIC_CPT2 = byteArrayOf(0x43, 0x50, 0x54, 0x32) // "CPT2"

  private val random = SecureRandom()

  fun u32LE(value: Int): ByteArray = byteArrayOf(
    (value and 0xff).toByte(),
    ((value ushr 8) and 0xff).toByte(),
    ((value ushr 16) and 0xff).toByte(),
    ((value ushr 24) and 0xff).toByte()
  )

  fun readU32LE(b: ByteArray, offset: Int = 0): Long {
    val b0 = (b[offset].toInt() and 0xff).toLong()
    val b1 = (b[offset + 1].toInt() and 0xff).toLong() shl 8
    val b2 = (b[offset + 2].toInt() and 0xff).toLong() shl 16
    val b3 = (b[offset + 3].toInt() and 0xff).toLong() shl 24
    return b0 or b1 or b2 or b3
  }

  fun keySpec(key: ByteArray): SecretKeySpec {
    if (key.size != 32) throw CodedException("ERR_CRYPTO", "Invalid AES-256 key length", null)
    return SecretKeySpec(key, "AES")
  }

  fun seal(plaintext: ByteArray, key: SecretKeySpec, context: String): ByteArray {
    val nonce = ByteArray(NONCE_LEN)
    random.nextBytes(nonce)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(TAG_BITS, nonce))
    cipher.updateAAD(context.toByteArray(Charsets.UTF_8))
    val ct = cipher.doFinal(plaintext)
    val out = ByteArray(NONCE_LEN + ct.size)
    System.arraycopy(nonce, 0, out, 0, NONCE_LEN)
    System.arraycopy(ct, 0, out, NONCE_LEN, ct.size)
    return out
  }

  fun sealSlice(plaintext: ByteArray, length: Int, key: SecretKeySpec, context: String): ByteArray {
    val nonce = ByteArray(NONCE_LEN)
    random.nextBytes(nonce)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(TAG_BITS, nonce))
    cipher.updateAAD(context.toByteArray(Charsets.UTF_8))
    val ct = cipher.doFinal(plaintext, 0, length)
    val out = ByteArray(NONCE_LEN + ct.size)
    System.arraycopy(nonce, 0, out, 0, NONCE_LEN)
    System.arraycopy(ct, 0, out, NONCE_LEN, ct.size)
    return out
  }

  fun open(combined: ByteArray, key: SecretKeySpec, context: String): ByteArray {
    return openSlice(combined, 0, combined.size, key, context)
  }

  fun openSlice(combined: ByteArray, offset: Int, length: Int, key: SecretKeySpec, context: String): ByteArray {
    if (length < NONCE_LEN + TAG_LEN) {
      throw CodedException("ERR_CRYPTO", "Ciphertext too short", null)
    }
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, combined, offset, NONCE_LEN))
    cipher.updateAAD(context.toByteArray(Charsets.UTF_8))
    return cipher.doFinal(combined, offset + NONCE_LEN, length - NONCE_LEN)
  }

  fun sealBytes(plaintext: ByteArray, keyBytes: ByteArray, context: String): ByteArray {
    return seal(plaintext, keySpec(keyBytes), context)
  }

  fun openBytes(combined: ByteArray, keyBytes: ByteArray, context: String): ByteArray {
    return open(combined, keySpec(keyBytes), context)
  }

  fun writeFileAtomic(target: File, data: ByteArray) {
    val parent = target.parentFile ?: throw CodedException("ERR_FILE_URI", "No parent directory: ${target.path}", null)
    if (!parent.exists()) parent.mkdirs()
    val tmp = File(parent, ".${target.name}.tmp-${UUID.randomUUID()}")
    try {
      FileOutputStream(tmp).use { out ->
        out.write(data)
        out.fd.sync()
      }
      moveAtomic(tmp, target)
    } catch (e: Exception) {
      tmp.delete()
      throw e
    }
  }

  private fun moveAtomic(tmp: File, target: File) {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
    } else if (!tmp.renameTo(target)) {
      if (target.exists()) target.delete()
      if (!tmp.renameTo(target)) {
        throw CodedException("ERR_ATOMIC_WRITE", "Atomic rename failed", null)
      }
    }
  }

  fun encryptFile(
    source: File,
    dest: File,
    masterKeyBytes: ByteArray,
    itemId: String,
    itemKeyBytes: ByteArray?,
    wrappedKeyBytes: ByteArray?,
    opId: String?
  ): Long {
    val startEpoch = VaultCancellation.currentEpoch()
    try {
      if (VaultCancellation.isCancelled(opId, startEpoch)) throw CodedException("ERR_CANCELLED", "Operation cancelled", null)
      val masterKey = keySpec(masterKeyBytes)
      val rawItemKey: ByteArray
      val wrappedKey: ByteArray
      if (itemKeyBytes != null && wrappedKeyBytes != null) {
        if (itemKeyBytes.size != 32) throw CodedException("ERR_CRYPTO", "Invalid item key length", null)
        rawItemKey = itemKeyBytes.copyOf()
        wrappedKey = wrappedKeyBytes
      } else {
        rawItemKey = ByteArray(32)
        random.nextBytes(rawItemKey)
        wrappedKey = seal(rawItemKey, masterKey, "item-key:$itemId")
      }
      val itemKey = SecretKeySpec(rawItemKey, "AES")
      rawItemKey.fill(0)

      val totalSize = source.length()
      val parent = dest.parentFile ?: throw CodedException("ERR_FILE_URI", "No parent directory", null)
      if (!parent.exists()) parent.mkdirs()
      val tmp = File(parent, ".tmp-$itemId-${UUID.randomUUID()}")

      val buffer = ByteArray(CHUNK_SIZE)
      var offset = 0L
      try {
        FileInputStream(source).use { input ->
          FileOutputStream(tmp).use { output ->
            output.write(MAGIC_CPX2)
            output.write(u32LE(wrappedKey.size))
            output.write(wrappedKey)

            var index = 0
            do {
              if (VaultCancellation.isCancelled(opId, startEpoch)) throw CodedException("ERR_CANCELLED", "Operation cancelled", null)
              val read = readUpTo(input, buffer, CHUNK_SIZE)
              // The source holds fewer bytes than its size said (it shrank, or a copy was cut short): stop rather
              // than seal empty chunks for ever.
              if (read == 0 && offset < totalSize) throw CodedException("ERR_CRYPTO", "Source ended early", null)
              offset += read.toLong()
              val last = offset >= totalSize
              val sealed = sealSlice(buffer, read, itemKey, "$itemId:$index:${if (last) 1 else 0}")
              output.write(u32LE(sealed.size))
              output.write(sealed)
              index++
            } while (offset < totalSize)

            if (VaultCancellation.isCancelled(opId, startEpoch)) throw CodedException("ERR_CANCELLED", "Operation cancelled", null)
            output.fd.sync()
          }
        }
        if (VaultCancellation.isCancelled(opId, startEpoch)) throw CodedException("ERR_CANCELLED", "Operation cancelled", null)
        moveAtomic(tmp, dest)
        // The plaintext bytes actually read and sealed, not the size reported before reading.
        return offset
      } catch (e: Exception) {
        tmp.delete()
        throw e
      } finally {
        buffer.fill(0)
      }
    } finally {
      VaultCancellation.clear(opId)
    }
  }

  fun decryptFile(
    source: File,
    dest: File,
    masterKeyBytes: ByteArray,
    itemId: String,
    opId: String?
  ) {
    val startEpoch = VaultCancellation.currentEpoch()
    try {
      if (VaultCancellation.isCancelled(opId, startEpoch)) throw CodedException("ERR_CANCELLED", "Operation cancelled", null)
      val masterKey = keySpec(masterKeyBytes)
      val totalSize = source.length()
      val parent = dest.parentFile
      if (parent != null && !parent.exists()) parent.mkdirs()

      try {
        FileInputStream(source).use { input ->
          FileOutputStream(dest).use { output ->
            val magic = readExact(input, 4) ?: throw CodedException("ERR_CRYPTO", "Not a Cloakpix file", null)
            var offset = 4L
            val fileKey: SecretKeySpec = when {
              magic.contentEquals(MAGIC_CPX2) -> {
                val lenBytes = readExact(input, 4) ?: throw CodedException("ERR_CRYPTO", "Truncated Cloakpix file", null)
                offset += 4
                val wrappedLen = readU32LE(lenBytes).toInt()
                if (wrappedLen < 28 || wrappedLen > 256) throw CodedException("ERR_CRYPTO", "Damaged Cloakpix file", null)
                val wrapped = readExact(input, wrappedLen) ?: throw CodedException("ERR_CRYPTO", "Truncated Cloakpix file", null)
                offset += wrappedLen
                val rawKey = open(wrapped, masterKey, "item-key:$itemId")
                try {
                  keySpec(rawKey)
                } finally {
                  rawKey.fill(0)
                }
              }
              magic.contentEquals(MAGIC_CPX1) -> masterKey
              else -> throw CodedException("ERR_CRYPTO", "Not a Cloakpix file", null)
            }

            var index = 0
            while (offset < totalSize) {
              if (VaultCancellation.isCancelled(opId, startEpoch)) throw CodedException("ERR_CANCELLED", "Operation cancelled", null)
              val lenBytes = readExact(input, 4) ?: throw CodedException("ERR_CRYPTO", "Truncated Cloakpix file", null)
              offset += 4
              val length = readU32LE(lenBytes).toInt()
              if (length < 28 || length > CHUNK_SIZE + 28) throw CodedException("ERR_CRYPTO", "Damaged Cloakpix file", null)
              val sealed = readExact(input, length) ?: throw CodedException("ERR_CRYPTO", "Truncated Cloakpix file", null)
              offset += length
              val last = offset >= totalSize
              val plain = open(sealed, fileKey, "$itemId:$index:${if (last) 1 else 0}")
              if (plain.isNotEmpty()) output.write(plain)
              index++
            }
            if (index == 0) throw CodedException("ERR_CRYPTO", "Truncated Cloakpix file", null)
            if (VaultCancellation.isCancelled(opId, startEpoch)) throw CodedException("ERR_CANCELLED", "Operation cancelled", null)
          }
        }
      } catch (e: Exception) {
        dest.delete()
        throw e
      }
    } finally {
      VaultCancellation.clear(opId)
    }
  }

  /**
   * Reads a CPX2 item file back without writing anything, and throws unless it holds exactly [plainSize] plaintext
   * bytes that open with the item's own key:
   * 1. the wrapped key at its start opens with the master key for [itemId] (a file belonging to another item doesn't);
   * 2. the file's length is exactly what [plainSize] bytes make in 1 MB chunks (a missing, extra or short chunk fails);
   * 3. every chunk ([full]), or only the first and the last, opens with its position and last-chunk flag.
   * Plaintext is zeroed after each chunk. CPX1 files never pass.
   */
  fun checkFile(
    source: File,
    masterKeyBytes: ByteArray,
    itemId: String,
    plainSize: Long,
    full: Boolean,
    opId: String?
  ) {
    val startEpoch = VaultCancellation.currentEpoch()
    try {
      if (VaultCancellation.isCancelled(opId, startEpoch)) throw CodedException("ERR_CANCELLED", "Operation cancelled", null)
      if (plainSize < 0) throw CodedException("ERR_CRYPTO", "Damaged Cloakpix file", null)
      val masterKey = keySpec(masterKeyBytes)
      if (!source.isFile) throw CodedException("ERR_CRYPTO", "Missing Cloakpix file", null)
      try {
        RandomAccessFile(source, "r").use { file ->
          val fileSize = file.length()
          val magic = ByteArray(4)
          file.readFully(magic)
          if (!magic.contentEquals(MAGIC_CPX2)) throw CodedException("ERR_CRYPTO", "Not a Cloakpix file", null)
          val lenBytes = ByteArray(4)
          file.readFully(lenBytes)
          val wrappedLen = readU32LE(lenBytes).toInt()
          if (wrappedLen < 28 || wrappedLen > 256) throw CodedException("ERR_CRYPTO", "Damaged Cloakpix file", null)
          val wrapped = ByteArray(wrappedLen)
          file.readFully(wrapped)
          val rawKey = open(wrapped, masterKey, "item-key:$itemId")
          val fileKey = try {
            keySpec(rawKey)
          } finally {
            rawKey.fill(0)
          }

          val chunk = CHUNK_SIZE.toLong()
          val count = max(1L, (plainSize + chunk - 1) / chunk)
          val lastPlain = plainSize - (count - 1) * chunk
          val header = 8L + wrappedLen
          val expected = header + (count - 1) * CHUNK_STRIDE.toLong() + lastPlain + CHUNK_OVERHEAD.toLong()
          if (fileSize != expected) throw CodedException("ERR_CRYPTO", "Damaged Cloakpix file", null)

          val indices: List<Long> = if (full) (0L until count).toList() else if (count == 1L) listOf(0L) else listOf(0L, count - 1)
          val chunkLen = ByteArray(4)
          for (index in indices) {
            if (VaultCancellation.isCancelled(opId, startEpoch)) throw CodedException("ERR_CANCELLED", "Operation cancelled", null)
            val last = index == count - 1
            val plainLength = (if (last) lastPlain else chunk).toInt()
            file.seek(header + index * CHUNK_STRIDE.toLong())
            file.readFully(chunkLen)
            if (readU32LE(chunkLen) != plainLength.toLong() + 28) throw CodedException("ERR_CRYPTO", "Damaged Cloakpix file", null)
            val sealed = ByteArray(plainLength + 28)
            file.readFully(sealed)
            val plain = open(sealed, fileKey, "$itemId:$index:${if (last) 1 else 0}")
            try {
              if (plain.size != plainLength) throw CodedException("ERR_CRYPTO", "Damaged Cloakpix file", null)
            } finally {
              plain.fill(0)
            }
          }
          if (VaultCancellation.isCancelled(opId, startEpoch)) throw CodedException("ERR_CANCELLED", "Operation cancelled", null)
        }
      } catch (e: EOFException) {
        throw CodedException("ERR_CRYPTO", "Truncated Cloakpix file", null)
      }
    } finally {
      VaultCancellation.clear(opId)
    }
  }

  fun createEncryptedThumbnail(
    source: File,
    dest: File,
    masterKeyBytes: ByteArray,
    itemId: String,
    itemKeyBytes: ByteArray,
    wrappedKeyBytes: ByteArray,
    maxShortSide: Int,
    quality: Double
  ): Boolean {
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeFile(source.path, bounds)
    val rawW = bounds.outWidth
    val rawH = bounds.outHeight
    if (rawW <= 0 || rawH <= 0 || maxShortSide <= 0) return false

    // The short side down to maxShortSide and the long side to at most 2048 (or maxShortSide if larger), as on iPhone,
    // with one scale so the shape stays: capping each side on its own squashed wide panoramas for good. Turning the
    // picture upright (EXIF) swaps the sides but not which is shorter, so the scale is known before decoding.
    val longCap = max(maxShortSide, 2048)
    val scale = min(maxShortSide.toFloat() / min(rawW, rawH).toFloat(), longCap.toFloat() / max(rawW, rawH).toFloat())
    // Decode at the largest power-of-two reduction that still leaves at least the final size.
    var sampleSize = 1
    while (scale * sampleSize * 2 <= 1f) {
      sampleSize *= 2
    }

    val decodeOpts = BitmapFactory.Options().apply { inSampleSize = sampleSize }
    var decoded = BitmapFactory.decodeFile(source.path, decodeOpts) ?: return false
    try {
      val oriented = applyExifOrientation(decoded, source)
      if (oriented !== decoded) {
        decoded.recycle()
        decoded = oriented
      }

      val w = decoded.width
      val h = decoded.height
      val left = min(maxShortSide.toFloat() / min(w, h).toFloat(), longCap.toFloat() / max(w, h).toFloat())
      val finalBitmap = if (left < 1f) {
        val targetW = max(1, Math.round(w * left))
        val targetH = max(1, Math.round(h * left))
        Bitmap.createScaledBitmap(decoded, targetW, targetH, true)
      } else {
        decoded
      }

      val jpeg = try {
        val baos = ByteArrayOutputStream()
        val q = max(1, min(100, (quality * 100.0).toInt()))
        if (!finalBitmap.compress(Bitmap.CompressFormat.JPEG, q, baos)) return false
        baos.toByteArray()
      } finally {
        if (finalBitmap !== decoded) finalBitmap.recycle()
      }

      val itemKey = keySpec(itemKeyBytes)
      val sealed = seal(jpeg, itemKey, "thumb:$itemId")
      val out = ByteArray(8 + wrappedKeyBytes.size + sealed.size)
      System.arraycopy(MAGIC_CPT2, 0, out, 0, 4)
      System.arraycopy(u32LE(wrappedKeyBytes.size), 0, out, 4, 4)
      System.arraycopy(wrappedKeyBytes, 0, out, 8, wrappedKeyBytes.size)
      System.arraycopy(sealed, 0, out, 8 + wrappedKeyBytes.size, sealed.size)
      writeFileAtomic(dest, out)
      return true
    } finally {
      decoded.recycle()
    }
  }

  /**
   * Decrypts a CPT2/CPT1 thumbnail into a decoded Bitmap. With [maxShortSide] above 0, a JPEG whose short side is
   * longer than that is decoded with its short side at [maxShortSide] px; one already that small or smaller, or with
   * [maxShortSide] 0, is decoded as stored. Never scaled up.
   */
  fun decryptThumbnailImage(
    source: File,
    masterKeyBytes: ByteArray,
    itemId: String,
    appContext: AppContext,
    maxShortSide: Int = 0
  ): VaultImageRef? {
    if (!source.exists()) return null
    val masterKey = keySpec(masterKeyBytes)
    val bytes = source.readBytes()
    val jpeg: ByteArray = if (bytes.size >= 8 && bytes.copyOfRange(0, 4).contentEquals(MAGIC_CPT2)) {
      val wrappedLen = readU32LE(bytes, 4).toInt()
      val opened = if (wrappedLen in 28..256 && 8 + wrappedLen < bytes.size) {
        try {
          val rawKey = openSlice(bytes, 8, wrappedLen, masterKey, "item-key:$itemId")
          try {
            openSlice(bytes, 8 + wrappedLen, bytes.size - 8 - wrappedLen, keySpec(rawKey), "thumb:$itemId")
          } finally {
            rawKey.fill(0)
          }
        } catch (_: Exception) {
          null
        }
      } else {
        null
      }
      opened ?: open(bytes, masterKey, "thumb:$itemId")
    } else {
      open(bytes, masterKey, "thumb:$itemId")
    }

    val bitmap = (if (maxShortSide > 0) decodeDownsampled(jpeg, maxShortSide) else null)
      ?: BitmapFactory.decodeByteArray(jpeg, 0, jpeg.size)
      ?: throw CodedException("ERR_DECODE", "Failed to decode thumbnail image", null)
    // Starts the bitmap's upload to the GPU now, on the render thread, rather than in the first frame that draws it.
    bitmap.prepareToDraw()
    return VaultImageRef(bitmap, appContext)
  }

  /**
   * Decodes a JPEG with its short side at [maxShortSide] px: the largest power-of-two inSampleSize that stays at or
   * above it (the decoder skips the rest of the pixels), then an exact filtered scale. Null when the JPEG's short side
   * is already [maxShortSide] or less, or it can't be decoded: the caller decodes it as stored.
   */
  private fun decodeDownsampled(jpeg: ByteArray, maxShortSide: Int): Bitmap? {
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeByteArray(jpeg, 0, jpeg.size, bounds)
    val shortSide = min(bounds.outWidth, bounds.outHeight)
    if (shortSide <= 0 || shortSide <= maxShortSide) return null
    var sampleSize = 1
    while (shortSide / (sampleSize * 2) >= maxShortSide) {
      sampleSize *= 2
    }
    val decoded = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.size, BitmapFactory.Options().apply { inSampleSize = sampleSize })
      ?: return null
    val decodedShort = min(decoded.width, decoded.height)
    if (decodedShort <= maxShortSide) return decoded
    val scale = maxShortSide.toFloat() / decodedShort.toFloat()
    val width = max(1, (decoded.width * scale).roundToInt())
    val height = max(1, (decoded.height * scale).roundToInt())
    val scaled = Bitmap.createScaledBitmap(decoded, width, height, true)
    if (scaled !== decoded) decoded.recycle()
    return scaled
  }

  fun listFileNames(dir: File): List<String> {
    return dir.list()?.toList() ?: Collections.emptyList()
  }

  /**
   * A folder's files with their sizes, and its subfolders, read in one call. A backup of a big vault needs every
   * file's size; asking for each from JavaScript was tens of thousands of calls on the JS thread.
   */
  fun listFileSizes(dir: File): Map<String, Any> {
    val names = ArrayList<String>()
    val sizes = ArrayList<Double>()
    val dirs = ArrayList<String>()
    for (entry in dir.listFiles() ?: emptyArray()) {
      if (entry.isDirectory) {
        dirs.add(entry.name)
      } else {
        names.add(entry.name)
        sizes.add(entry.length().toDouble())
      }
    }
    return mapOf("names" to names, "sizes" to sizes, "dirs" to dirs)
  }

  fun deviceThermalAndPower(context: Context): Map<String, Boolean> {
    val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
    val lowPower = pm?.isPowerSaveMode == true
    val thermalBlocked = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && pm != null) {
      pm.currentThermalStatus >= PowerManager.THERMAL_STATUS_SEVERE
    } else {
      false
    }
    return mapOf("lowPowerMode" to lowPower, "thermalBlocked" to thermalBlocked)
  }

  private fun applyExifOrientation(bitmap: Bitmap, file: File): Bitmap {
    val orientation = try {
      ExifInterface(file.path).getAttributeInt(ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_NORMAL)
    } catch (_: Exception) {
      ExifInterface.ORIENTATION_NORMAL
    }
    val matrix = Matrix()
    when (orientation) {
      ExifInterface.ORIENTATION_ROTATE_90 -> matrix.postRotate(90f)
      ExifInterface.ORIENTATION_ROTATE_180 -> matrix.postRotate(180f)
      ExifInterface.ORIENTATION_ROTATE_270 -> matrix.postRotate(270f)
      ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> matrix.postScale(-1f, 1f)
      ExifInterface.ORIENTATION_FLIP_VERTICAL -> matrix.postScale(1f, -1f)
      ExifInterface.ORIENTATION_TRANSPOSE -> {
        matrix.postRotate(90f)
        matrix.postScale(-1f, 1f)
      }
      ExifInterface.ORIENTATION_TRANSVERSE -> {
        matrix.postRotate(270f)
        matrix.postScale(-1f, 1f)
      }
      else -> return bitmap
    }
    return Bitmap.createBitmap(bitmap, 0, 0, bitmap.width, bitmap.height, matrix, true)
  }

  private fun readUpTo(input: FileInputStream, buffer: ByteArray, max: Int): Int {
    var total = 0
    while (total < max) {
      val n = input.read(buffer, total, max - total)
      if (n <= 0) break
      total += n
    }
    return total
  }

  private fun readExact(input: FileInputStream, count: Int): ByteArray? {
    val buf = ByteArray(count)
    var total = 0
    while (total < count) {
      val n = input.read(buf, total, count - total)
      if (n <= 0) return null
      total += n
    }
    return buf
  }
}
