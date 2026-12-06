package expo.modules.vaultnative

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.content.res.AssetFileDescriptor
import android.database.Cursor
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.ProxyFileDescriptorCallback
import android.os.storage.StorageManager
import android.system.ErrnoException
import android.system.OsConstants
import android.webkit.MimeTypeMap
import java.io.FileNotFoundException

/**
 * Private (android:exported="false") ContentProvider exposing active vault video streams via
 * StorageManager.openProxyFileDescriptor. Streams decrypted chunks on demand in memory without
 * sockets, cleartext HTTP, or plaintext temp files on disk.
 */
class VaultVideoProvider : ContentProvider() {
  private var handlerThread: HandlerThread? = null
  private var handler: Handler? = null

  override fun onCreate(): Boolean = true

  @Synchronized
  private fun ensureHandler(): Handler {
    handler?.let { return it }
    val thread = HandlerThread("cloakpix-video-stream").apply { start() }
    val h = Handler(thread.looper)
    handlerThread = thread
    handler = h
    return h
  }

  override fun getType(uri: Uri): String {
    val ext = uri.lastPathSegment?.substringAfterLast('.', "")?.lowercase() ?: ""
    return MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "video/mp4"
  }

  override fun openAssetFile(uri: Uri, mode: String): AssetFileDescriptor {
    if (mode != "r") throw FileNotFoundException("Read-only stream")
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
      throw FileNotFoundException("Proxy file descriptors require API 26+")
    }
    val streamId = uri.pathSegments.firstOrNull() ?: throw FileNotFoundException("Missing stream id")
    val reader = VaultVideoStreamRegistry.reader(streamId) ?: throw FileNotFoundException("Stream closed")
    val ctx = context ?: throw FileNotFoundException("Missing context")
    val storageManager = ctx.getSystemService(Context.STORAGE_SERVICE) as StorageManager
    val pfd = storageManager.openProxyFileDescriptor(
      ParcelFileDescriptor.MODE_READ_ONLY,
      object : ProxyFileDescriptorCallback() {
        override fun onGetSize(): Long = reader.plaintextSize

        override fun onRead(offset: Long, size: Int, data: ByteArray): Int {
          return try {
            reader.readInto(offset, size, data)
          } catch (_: Exception) {
            throw ErrnoException("onRead", OsConstants.EIO)
          }
        }

        override fun onRelease() {
          // Reader lifecycle is managed by VaultVideoStreamRegistry.closeStream / closeAll.
        }
      },
      ensureHandler()
    )
    return AssetFileDescriptor(pfd, 0, reader.plaintextSize)
  }

  override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
    return openAssetFile(uri, mode).parcelFileDescriptor
  }

  override fun query(
    uri: Uri,
    projection: Array<out String>?,
    selection: String?,
    selectionArgs: Array<out String>?,
    sortOrder: String?
  ): Cursor? = null

  override fun insert(uri: Uri, values: ContentValues?): Uri? = null
  override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0
  override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?): Int = 0
}
