# cmake/sign_openssl.cmake
# Optional FIPS 204 ML-DSA-65 detached signature layer backed by native OpenSSL 3.5+.

find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)

add_library(fenc_sign_openssl STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/sign_openssl/sign_openssl.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/sign_openssl/mlkem_openssl.cpp"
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
