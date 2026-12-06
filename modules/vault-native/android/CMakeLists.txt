cmake_minimum_required(VERSION 3.22.1)
project(vaultnative C)

# Shared Argon2 C sources with iOS (../cpp/argon2). Based on upstream ref.c (opt.c needs x86 SSE),
# with an ARM64 NEON fast path for Blake2/G rounds (bit-identical to the portable reference).
set(ARGON2_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../cpp/argon2)

add_library(vaultnative SHARED
  ${CMAKE_CURRENT_SOURCE_DIR}/../cpp/argon2_jni.c
  ${ARGON2_DIR}/src/argon2.c
  ${ARGON2_DIR}/src/core.c
  ${ARGON2_DIR}/src/encoding.c
  ${ARGON2_DIR}/src/ref.c
  ${ARGON2_DIR}/src/thread.c
  ${ARGON2_DIR}/src/blake2/blake2b.c
)
target_include_directories(vaultnative PRIVATE ${ARGON2_DIR}/include)
# 16 KB page alignment, required for Google Play on Android 15+ devices.
target_link_options(vaultnative PRIVATE "-Wl,-z,max-page-size=16384")
