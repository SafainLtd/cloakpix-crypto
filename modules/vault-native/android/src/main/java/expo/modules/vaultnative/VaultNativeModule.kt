package expo.modules.vaultnative

import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.exception.Exceptions
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.UUID

/**
 * Native pieces of the vault that JS can't do well. See ios/VaultNativeModule.swift.
 *
 * Android needs nothing for backups: app.json sets allowBackup to false, so the app's files are
 * already left out of Google backups. excludeFromBackup is there so the JS side can call it on
 * both platforms.
 */
class VaultNativeModule : Module() {
  private val argon2Lock = Any()
  private val context: Context
    get() = appContext.reactContext ?: throw Exceptions.ReactContextLost()
  private val clockBootId: String by lazy {
    try {
      "android-${Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT)}"
    } catch (_: Exception) {
      // No boot identifier: never trust a persisted deadline from another process.
      UUID.randomUUID().toString()
    }
  }

  override fun definition() = ModuleDefinition {
    Name("VaultNative")

    Function("securityClock") {
      mapOf("uptimeMs" to SystemClock.elapsedRealtime().toDouble(), "bootId" to clockBootId)
    }

    AsyncFunction("argon2id") { password: ByteArray, salt: ByteArray, iterations: Int, memoryKiB: Int, parallelism: Int, length: Int ->
      // One at a time, so two unlock attempts never hold 2 × 128 MiB at once.
      try {
        synchronized(argon2Lock) {
          Argon2.hash(password, salt, iterations, memoryKiB, parallelism, length)
        } ?: throw CodedException("ERR_ARGON2", "Argon2id failed", null)
      } finally {
        password.fill(0)
      }
    }

    // The passcode's Keystore step (HardwareKey.kt).
    AsyncFunction("hardwareKeyLevel") { HardwareKey.level(context) }

    AsyncFunction("hardwareKeyMix") { input: ByteArray ->
      if (input.size < 32) throw CodedException("ERR_HARDWARE_KEY", "input too short", null)
      HardwareKey.mix(context, input)
    }

    AsyncFunction("deleteHardwareKey") { HardwareKey.delete() }

    AsyncFunction("writeFileAtomic") { uri: String, data: ByteArray ->
      val target = fileOf(uri)
      val parent = target.parentFile ?: throw CodedException("ERR_FILE_URI", "No parent directory: $uri", null)
      val tmp = File(parent, ".${target.name}.tmp-${UUID.randomUUID()}")
      try {
        FileOutputStream(tmp).use { out ->
          out.write(data)
          out.fd.sync()
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
          Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } else if (!tmp.renameTo(target)) {
          throw CodedException("ERR_ATOMIC_WRITE", "Atomic rename failed", null)
        }
      } catch (e: Exception) {
        tmp.delete()
        throw e
      }
    }

    Function("excludeFromBackup") { _: String -> true }

    Function("isExcludedFromBackup") { _: String -> true }

    Function("protectFileComplete") { _: String -> true }

    // Location in files leaving the vault (LocationCheck.kt). The removal is in JS.
    AsyncFunction("imageHasLocation") { uri: String -> LocationCheck.imageHasLocation(fileOf(uri)) }

    AsyncFunction("videoHasLocation") { uri: String -> LocationCheck.videoHasLocation(fileOf(uri)) }

    // iOS rewrites a photo's metadata through ImageIO when the JS pass couldn't; there's no such
    // fallback here, so the file isn't shared.
    AsyncFunction("removeImageLocation") { _: String -> false }
  }

  private fun fileOf(uri: String): File {
    val path = if (uri.startsWith("file:")) Uri.parse(uri).path else uri
    if (path.isNullOrEmpty() || !path.startsWith("/")) throw CodedException("ERR_FILE_URI", "Not a file URI: $uri", null)
    return File(path)
  }
}
