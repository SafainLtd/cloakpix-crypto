package expo.modules.vaultnative

import android.content.Context
import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.exception.Exceptions
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition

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

  override fun definition() = ModuleDefinition {
    Name("VaultNative")

    AsyncFunction("argon2id") { password: ByteArray, salt: ByteArray, iterations: Int, memoryKiB: Int, parallelism: Int, length: Int ->
      // One at a time, so two unlock attempts never hold 2 × 128 MiB at once.
      synchronized(argon2Lock) {
        Argon2.hash(password, salt, iterations, memoryKiB, parallelism, length)
      } ?: throw CodedException("ERR_ARGON2", "Argon2id failed", null)
    }

    // The passcode's Keystore step (HardwareKey.kt).
    AsyncFunction("hardwareKeyLevel") { HardwareKey.level(context) }

    AsyncFunction("hardwareKeyMix") { input: ByteArray ->
      if (input.size < 32) throw CodedException("ERR_HARDWARE_KEY", "input too short", null)
      HardwareKey.mix(context, input)
    }

    Function("excludeFromBackup") { _: String -> true }

    Function("isExcludedFromBackup") { _: String -> true }
  }
}
