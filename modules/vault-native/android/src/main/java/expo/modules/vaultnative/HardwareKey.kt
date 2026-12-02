package expo.modules.vaultnative

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.security.GeneralSecurityException
import java.security.ProviderException
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * The passcode's hardware step (KDF v3, src/core/crypto/keys.ts). The iOS side is ios/HardwareKey.swift.
 *
 * An HMAC-SHA256 key made inside Android Keystore: in StrongBox (a separate security chip) where the
 * phone has one, otherwise in the TEE (the processor's secure area). Keystore never hands the key out,
 * so the HMAC of a passcode's Argon2id output can only be worked out on this phone, and a copy of the
 * app's files can't be attacked on other hardware. Keystore keys aren't backed up or moved to a new phone.
 */
internal object HardwareKey {
  private const val ALIAS = "cloakpix.hardware-key.v3"

  /** "strongbox", "tee" or "software" (emulators, and phones without secure hardware). Makes the key on first use. */
  @Synchronized
  fun level(context: Context): String = levelOf(key(context))

  /** 32 bytes only this phone's key can compute from `input`. Makes the key on first use. */
  @Synchronized
  fun mix(context: Context, input: ByteArray): ByteArray {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(key(context))
    return mac.doFinal(input)
  }

  /** Deletes the Keystore hardware key so prior passcode derivations can never be recomputed. */
  @Synchronized
  fun delete() {
    val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    if (store.containsAlias(ALIAS)) store.deleteEntry(ALIAS)
  }

  private fun key(context: Context): SecretKey {
    val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    (store.getKey(ALIAS, null) as SecretKey?)?.let { return it }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
      context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
    ) {
      try {
        return generate(strongBox = true)
      } catch (e: ProviderException) {
        // StrongBoxUnavailableException, or StrongBox refused the key: use the TEE.
      } catch (e: GeneralSecurityException) {
        // Some Android 9–11 HALs reject StrongBox parameters with a checked exception
        // (including InvalidAlgorithmParameterException), rather than ProviderException.
      }
    }
    return generate(strongBox = false)
  }

  private fun generate(strongBox: Boolean): SecretKey {
    val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN).apply {
      if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setIsStrongBoxBacked(true)
    }.build()
    return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore").run {
      init(spec)
      generateKey()
    }
  }

  private fun levelOf(key: SecretKey): String {
    val info = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java) as KeyInfo
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      return when (info.securityLevel) {
        KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT, KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "tee"
        else -> "software"
      }
    }
    @Suppress("DEPRECATION")
    return if (info.isInsideSecureHardware) "tee" else "software"
  }
}
