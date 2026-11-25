package expo.modules.vaultnative

/** Argon2id from the reference C code (../cpp/argon2), built by CMakeLists.txt. */
internal object Argon2 {
  init {
    System.loadLibrary("vaultnative")
  }

  /** Returns null if the parameters are invalid or the memory couldn't be allocated. */
  @JvmStatic
  external fun hash(password: ByteArray, salt: ByteArray, iterations: Int, memoryKiB: Int, parallelism: Int, length: Int): ByteArray?
}
