Pod::Spec.new do |s|
  s.name           = 'VaultNative'
  s.version        = '1.0.0'
  s.summary        = 'Argon2id key derivation, the Secure Enclave passcode key and backup exclusion for the Cloakpix vault.'
  s.description    = s.summary
  s.license        = 'Apache-2.0'
  s.author         = 'Cloakpix'
  s.homepage       = 'https://cloakpix.com'
  s.platforms      = { :ios => '16.4' }
  s.swift_version  = '5.9'
  s.source         = { git: '' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'

  # The podspec sits at the module root so iOS and Android build the same Argon2 C sources in cpp/.
  # Only the reference (portable) implementation: opt.c needs x86 SSE.
  s.source_files = [
    'ios/**/*.swift',
    'cpp/argon2/include/argon2.h',
    'cpp/argon2/src/{argon2,core,encoding,ref,thread}.{c,h}',
    'cpp/argon2/src/blake2/*.{c,h}',
  ]
  s.public_header_files = 'cpp/argon2/include/argon2.h'
  s.resource_bundles = { 'VaultNative_privacy' => ['ios/PrivacyInfo.xcprivacy'] }
  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'SWIFT_COMPILATION_MODE' => 'wholemodule',
    'HEADER_SEARCH_PATHS' => '"${PODS_TARGET_SRCROOT}/cpp/argon2/include"',
    'GCC_OPTIMIZATION_LEVEL' => '3',
  }
end
