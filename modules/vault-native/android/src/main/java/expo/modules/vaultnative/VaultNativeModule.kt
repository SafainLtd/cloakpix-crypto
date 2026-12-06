package expo.modules.vaultnative

import android.content.Context
import android.net.Uri
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.exception.Exceptions
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import java.io.File
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.ThreadFactory
import kotlin.math.max
import kotlin.math.min

/**
 * Native pieces of the vault that JS can't do well. See ios/VaultNativeModule.swift.
 *
 * Uses dedicated prioritized thread pools so Argon2id, interactive thumbnails/viewer decrypts,
 * hardware key operations, and parallel background import workers never block Expo's shared
 * AsyncFunctionQueue.
 */
class VaultNativeModule : Module() {
  private val argon2Lock = Any()
  private val cpuCount = Runtime.getRuntime().availableProcessors()

  private val argon2Executor = Executors.newSingleThreadExecutor(namedThreads("cloakpix-argon2", Process.THREAD_PRIORITY_DEFAULT))
  private val hardwareKeyExecutor = Executors.newSingleThreadExecutor(namedThreads("cloakpix-hwkey", Process.THREAD_PRIORITY_DEFAULT))
  private val interactiveExecutor = Executors.newFixedThreadPool(max(2, min(4, cpuCount)), namedThreads("cloakpix-interactive", Process.THREAD_PRIORITY_DEFAULT))
  private val workerExecutor = Executors.newFixedThreadPool(max(2, min(4, cpuCount)), namedThreads("cloakpix-workers", Process.THREAD_PRIORITY_BACKGROUND))

  private val argon2Scope = CoroutineScope(argon2Executor.asCoroutineDispatcher() + SupervisorJob())
  private val hardwareKeyScope = CoroutineScope(hardwareKeyExecutor.asCoroutineDispatcher() + SupervisorJob())
  private val interactiveScope = CoroutineScope(interactiveExecutor.asCoroutineDispatcher() + SupervisorJob())
  private val workerScope = CoroutineScope(workerExecutor.asCoroutineDispatcher() + SupervisorJob())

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

    OnDestroy {
      VaultVideoStreamRegistry.closeAll()
      argon2Scope.cancel()
      hardwareKeyScope.cancel()
      interactiveScope.cancel()
      workerScope.cancel()
      argon2Executor.shutdownNow()
      hardwareKeyExecutor.shutdownNow()
      interactiveExecutor.shutdownNow()
      workerExecutor.shutdownNow()
    }

    Function("securityClock") {
      mapOf("uptimeMs" to SystemClock.elapsedRealtime().toDouble(), "bootId" to clockBootId)
    }

    Function("cancelOperation") { opId: String ->
      VaultCancellation.cancel(opId)
    }

    Function("cancelAllOperations") {
      VaultCancellation.cancelAll()
    }

    Function("deviceThermalAndPower") {
      VaultCrypto.deviceThermalAndPower(context)
    }

    AsyncFunction("argon2id") { password: ByteArray, salt: ByteArray, iterations: Int, memoryKiB: Int, parallelism: Int, length: Int ->
      // One at a time on its own thread, so unlock attempts never hold 2 × 128 MiB or block Expo's queue.
      try {
        synchronized(argon2Lock) {
          Argon2.hash(password, salt, iterations, memoryKiB, parallelism, length)
        } ?: throw CodedException("ERR_ARGON2", "Argon2id failed", null)
      } finally {
        password.fill(0)
      }
    }.runOnQueue(argon2Scope)

    // The passcode's Keystore step (HardwareKey.kt).
    AsyncFunction("hardwareKeyLevel") { HardwareKey.level(context) }
      .runOnQueue(hardwareKeyScope)

    AsyncFunction("hardwareKeyMix") { input: ByteArray ->
      if (input.size < 32) throw CodedException("ERR_HARDWARE_KEY", "input too short", null)
      HardwareKey.mix(context, input)
    }.runOnQueue(hardwareKeyScope)

    AsyncFunction("deleteHardwareKey") { HardwareKey.delete() }
      .runOnQueue(hardwareKeyScope)

    AsyncFunction("sealBytes") { plaintext: ByteArray, key: ByteArray, contextStr: String ->
      VaultCrypto.sealBytes(plaintext, key, contextStr)
    }.runOnQueue(interactiveScope)

    AsyncFunction("openBytes") { combined: ByteArray, key: ByteArray, contextStr: String ->
      VaultCrypto.openBytes(combined, key, contextStr)
    }.runOnQueue(interactiveScope)

    AsyncFunction("encryptFile") { sourceUri: String, destUri: String, masterKey: ByteArray, itemId: String, itemKey: ByteArray?, wrappedKey: ByteArray?, opId: String? ->
      VaultCrypto.encryptFile(
        fileOf(sourceUri),
        fileOf(destUri),
        masterKey,
        itemId,
        itemKey,
        wrappedKey,
        opId
      ).toDouble()
    }.runOnQueue(workerScope)

    AsyncFunction("decryptFile") { sourceUri: String, destUri: String, masterKey: ByteArray, itemId: String, opId: String? ->
      VaultCrypto.decryptFile(fileOf(sourceUri), fileOf(destUri), masterKey, itemId, opId)
    }.runOnQueue(interactiveScope)

    AsyncFunction("decryptFileBackground") { sourceUri: String, destUri: String, masterKey: ByteArray, itemId: String, opId: String? ->
      VaultCrypto.decryptFile(fileOf(sourceUri), fileOf(destUri), masterKey, itemId, opId)
    }.runOnQueue(workerScope)

    AsyncFunction("createEncryptedThumbnail") { sourceUri: String, destUri: String, masterKey: ByteArray, itemId: String, itemKey: ByteArray, wrappedKey: ByteArray, maxShortSide: Int, quality: Double ->
      VaultCrypto.createEncryptedThumbnail(
        fileOf(sourceUri),
        fileOf(destUri),
        masterKey,
        itemId,
        itemKey,
        wrappedKey,
        maxShortSide,
        quality
      )
    }.runOnQueue(workerScope)

    AsyncFunction("decryptThumbnailImage") { sourceUri: String, masterKey: ByteArray, itemId: String ->
      VaultCrypto.decryptThumbnailImage(fileOf(sourceUri), masterKey, itemId, appContext)
    }.runOnQueue(interactiveScope)

    AsyncFunction("openVideoStream") { sourceUri: String, masterKey: ByteArray, itemId: String, ext: String ->
      VaultVideoStreamRegistry.openStream(context, fileOf(sourceUri), masterKey, itemId, ext)
    }.runOnQueue(interactiveScope)

    Function("closeVideoStream") { streamId: String ->
      VaultVideoStreamRegistry.closeStream(streamId)
    }

    Function("closeAllVideoStreams") {
      VaultVideoStreamRegistry.closeAll()
    }

    AsyncFunction("listFileNames") { dirUri: String ->
      VaultCrypto.listFileNames(fileOf(dirUri))
    }.runOnQueue(workerScope)

    AsyncFunction("listFileSizes") { dirUri: String ->
      VaultCrypto.listFileSizes(fileOf(dirUri))
    }.runOnQueue(workerScope)

    AsyncFunction("writeFileAtomic") { uri: String, data: ByteArray ->
      VaultCrypto.writeFileAtomic(fileOf(uri), data)
    }.runOnQueue(interactiveScope)

    Function("excludeFromBackup") { _: String -> true }

    Function("isExcludedFromBackup") { _: String -> true }

    Function("protectFileComplete") { _: String -> true }

    // Location in files leaving the vault (LocationCheck.kt). The removal is in JS.
    AsyncFunction("imageHasLocation") { uri: String -> LocationCheck.imageHasLocation(fileOf(uri)) }
      .runOnQueue(workerScope)

    AsyncFunction("videoHasLocation") { uri: String -> LocationCheck.videoHasLocation(fileOf(uri)) }
      .runOnQueue(workerScope)

    // iOS rewrites a photo's metadata through ImageIO when the JS pass couldn't; there's no such
    // fallback here, so the file isn't shared.
    AsyncFunction("removeImageLocation") { _: String -> false }
  }

  private fun fileOf(uri: String): File {
    val path = if (uri.startsWith("file:")) Uri.parse(uri).path else uri
    if (path.isNullOrEmpty() || !path.startsWith("/")) throw CodedException("ERR_FILE_URI", "Not a file URI: $uri", null)
    return File(path)
  }

  private fun namedThreads(prefix: String, priority: Int): ThreadFactory {
    var count = 0
    return ThreadFactory { r ->
      val index = ++count
      Thread({
        Process.setThreadPriority(priority)
        r.run()
      }, "$prefix-$index").apply { isDaemon = true }
    }
  }
}
