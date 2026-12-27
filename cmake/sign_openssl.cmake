# cmake/sign_openssl.cmake
# Consolidated native OpenSSL 3.5+ target (fenc_openssl / fenc::openssl):
# PQ signatures (ML-DSA-{44,65,87}, SLH-DSA-SHA2-{128f,128s}),
# ML-KEM-{512,768,1024}, AES-256-GCM, and multi-lane Argon2id.

find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)

add_library(fenc_openssl STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/sign_openssl/sign_openssl.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/sign_openssl/mlkem_openssl.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_openssl/openssl_backend.cpp"
)
add_library(fenc::openssl ALIAS fenc_openssl)

target_link_libraries(fenc_openssl
    PUBLIC
        fenc::core
    PRIVATE
        OpenSSL::Crypto
)

set_target_properties(fenc_openssl PROPERTIES
    POSITION_INDEPENDENT_CODE "${FENC_BUILD_SHARED_C_API}"
)

fenc_apply_cxx_flags(fenc_openssl)

# Route AeadId::Aes256Gcm and multi-lane Argon2id through the default CryptoPort
# when both backends are built.
if(TARGET fenc_sodium)
    target_link_libraries(fenc_sodium PRIVATE fenc::openssl)
    target_include_directories(fenc_sodium PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_openssl")
    target_compile_definitions(fenc_sodium PRIVATE FENC_WITH_OPENSSL=1)
endif()
