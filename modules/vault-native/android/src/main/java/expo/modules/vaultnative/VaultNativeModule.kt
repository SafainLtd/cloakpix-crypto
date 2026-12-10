package expo.modules.vaultnative

import android.content.ComponentCallbacks2
import android.content.Context
import android.content.res.Configuration
import android.net.Uri
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import com.facebook.react.bridge.ReactContext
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

// React Native's AppState "memoryWarning" device event. iOS sends it from RCTAppState; on Android AppState listens on
// RCTDeviceEventEmitter for the same name, but React Native never sends it there. Sent when Android asks the app to give
// memory back (VaultNativeModule.isMemoryWarning).
private const val MEMORY_WARNING_EVENT = "memoryWarning"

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

  // Tells JS (AppState "memoryWarning") when Android asks the app to give memory back. Registered on the application
  // context while the module exists. See isMemoryWarning for the levels that count.
  private var memoryCallbacksContext: Context? = null
  private val memoryCallbacks = object : ComponentCallbacks2 {
    override fun onTrimMemory(level: Int) {
      if (isMemoryWarning(level)) sendMemoryWarning()
    }

    override fun onConfigurationChanged(newConfig: Configuration) = Unit

    // Only called before Android 14, after the trim levels above.
    @Deprecated("Superseded by onTrimMemory")
    override fun onLowMemory() {
      sendMemoryWarning()
    }
  }

  // Runs on the main thread: a JS runtime that's going away must not take the app down with it.
  private fun sendMemoryWarning() {
    try {
      val react = appContext.reactContext as? ReactContext ?: return
      if (react.hasActiveReactInstance()) react.emitDeviceEvent(MEMORY_WARNING_EVENT)
    } catch (_: Exception) {
    }
  }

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

    // The JavaScript class for the decoded images that decryptThumbnailImage returns. On Android, expo-modules-core turns
    // a returned SharedRef whose class isn't registered into a plain JS object, without the SharedRef prototype.
    // expo-image only draws a source that is `instanceof SharedRef`; it reads anything else as a source without a URI
    // and draws nothing. Registered, the ref is a SharedRef subclass in JS, as iOS gives by default.
    Class(VaultImageRef::class)

    OnCreate {
      val app = appContext.reactContext?.applicationContext
      if (app != null) {
        app.registerComponentCallbacks(memoryCallbacks)
        memoryCallbacksContext = app
      }
    }

    OnDestroy {
      memoryCallbacksContext?.unregisterComponentCallbacks(memoryCallbacks)
      memoryCallbacksContext = null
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

    // Reads an item file back without writing anything (VaultCrypto.checkFile). Resolves true, or rejects.
    AsyncFunction("checkFile") { sourceUri: String, masterKey: ByteArray, itemId: String, plainSize: Double, full: Boolean, opId: String? ->
      if (plainSize < 0 || plainSize != Math.floor(plainSize) || plainSize >= 9.0e15) {
        throw CodedException("ERR_CRYPTO", "Damaged Cloakpix file", null)
      }
      VaultCrypto.checkFile(fileOf(sourceUri), masterKey, itemId, plainSize.toLong(), full, opId)
      true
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

    // The same, decoded with its short side at maxShortSide px when the stored JPEG is bigger than that. Its own
    // function, not a fourth argument: a binary without it then has no such function (JS checks for it) instead of
    // rejecting every call that passes four arguments to decryptThumbnailImage.
    AsyncFunction("decryptThumbnailImageSized") { sourceUri: String, masterKey: ByteArray, itemId: String, maxShortSide: Int ->
      VaultCrypto.decryptThumbnailImage(fileOf(sourceUri), masterKey, itemId, appContext, maxShortSide)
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

  /**
   * The trim levels that mean memory is short: RUNNING_LOW and RUNNING_CRITICAL while the app is on screen (Android 13
   * and earlier send these), and BACKGROUND and above once it's in the background. UI_HIDDEN only says the app left
   * the screen, and RUNNING_MODERATE isn't short yet.
   */
  @Suppress("DEPRECATION") // The RUNNING_* constants: Android 14 and later no longer send them.
  private fun isMemoryWarning(level: Int): Boolean =
    level >= ComponentCallbacks2.TRIM_MEMORY_RUNNING_LOW && level != ComponentCallbacks2.TRIM_MEMORY_UI_HIDDEN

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
