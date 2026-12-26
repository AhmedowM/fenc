# cmake/sign_openssl.cmake
# Optional PQ signature (ML-DSA-65, SLH-DSA-SHA2-128f) and KEM (ML-KEM-1024)
# targets backed by native OpenSSL 3.5+.

find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)

add_library(fenc_sign_openssl STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/sign_openssl/sign_openssl.cpp"
)
add_library(fenc::sign ALIAS fenc_sign_openssl)

target_link_libraries(fenc_sign_openssl
    PUBLIC
        fenc::core
    PRIVATE
        OpenSSL::Crypto
)

set_target_properties(fenc_sign_openssl PROPERTIES
    POSITION_INDEPENDENT_CODE "${FENC_BUILD_SHARED_C_API}"
)

fenc_apply_cxx_flags(fenc_sign_openssl)

add_library(fenc_mlkem_openssl STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/sign_openssl/mlkem_openssl.cpp"
)
add_library(fenc::mlkem ALIAS fenc_mlkem_openssl)

target_link_libraries(fenc_mlkem_openssl
    PUBLIC
        fenc::core
    PRIVATE
        OpenSSL::Crypto
)

set_target_properties(fenc_mlkem_openssl PROPERTIES
    POSITION_INDEPENDENT_CODE "${FENC_BUILD_SHARED_C_API}"
)

fenc_apply_cxx_flags(fenc_mlkem_openssl)

add_library(fenc_crypto_openssl STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_openssl/openssl_backend.cpp"
)
add_library(fenc::crypto_openssl ALIAS fenc_crypto_openssl)

target_link_libraries(fenc_crypto_openssl
    PUBLIC
        fenc::core
    PRIVATE
        OpenSSL::Crypto
)

set_target_properties(fenc_crypto_openssl PROPERTIES
    POSITION_INDEPENDENT_CODE "${FENC_BUILD_SHARED_C_API}"
)

fenc_apply_cxx_flags(fenc_crypto_openssl)

# Route AeadId::Aes256Gcm through the default CryptoPort when both backends are built.
if(TARGET fenc_crypto_sodium)
    target_link_libraries(fenc_crypto_sodium PRIVATE fenc::crypto_openssl)
    target_include_directories(fenc_crypto_sodium PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_openssl")
    target_compile_definitions(fenc_crypto_sodium PRIVATE FENC_WITH_OPENSSL=1)
endif()
