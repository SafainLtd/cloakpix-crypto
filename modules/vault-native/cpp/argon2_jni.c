// JNI bridge for Android: expo.modules.vaultnative.Argon2.hash → argon2id_hash_raw (reference code in argon2/).
#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "argon2.h"

static void wipe_bytes(void *ptr, size_t len) {
  volatile uint8_t *p = (volatile uint8_t *)ptr;
  while (len--) *p++ = 0;
}

JNIEXPORT jbyteArray JNICALL
Java_expo_modules_vaultnative_Argon2_hash(JNIEnv *env, jclass cls, jbyteArray password, jbyteArray salt,
                                          jint iterations, jint memory_kib, jint parallelism, jint length) {
  (void)cls;
  if (iterations <= 0 || parallelism <= 0 || parallelism > 0x00ffffff || (int64_t)memory_kib < (int64_t)8 * parallelism || length < 16) return NULL;

  jsize pwd_len = (*env)->GetArrayLength(env, password);
  jsize salt_len = (*env)->GetArrayLength(env, salt);
  jbyte *pwd = (*env)->GetByteArrayElements(env, password, NULL);
  jbyte *salt_bytes = (*env)->GetByteArrayElements(env, salt, NULL);
  uint8_t *out = malloc((size_t)length);

  int status = ARGON2_MEMORY_ALLOCATION_ERROR;
  if (pwd && salt_bytes && out) {
    status = argon2id_hash_raw((uint32_t)iterations, (uint32_t)memory_kib, (uint32_t)parallelism, pwd, (size_t)pwd_len,
                               salt_bytes, (size_t)salt_len, out, (size_t)length);
  }

  jbyteArray result = NULL;
  if (status == ARGON2_OK) {
    result = (*env)->NewByteArray(env, length);
    if (result) (*env)->SetByteArrayRegion(env, result, 0, length, (const jbyte *)out);
  }

  // Wipe the passcode copy and the derived key before handing the memory back.
  if (pwd) {
    wipe_bytes(pwd, (size_t)pwd_len);
    (*env)->ReleaseByteArrayElements(env, password, pwd, JNI_ABORT);
  }
  if (salt_bytes) (*env)->ReleaseByteArrayElements(env, salt, salt_bytes, JNI_ABORT);
  if (out) {
    wipe_bytes(out, (size_t)length);
    free(out);
  }
  return result;
}
