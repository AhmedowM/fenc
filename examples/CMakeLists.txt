cmake_minimum_required(VERSION 3.25)
project(fenc_examples LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

find_package(fenc CONFIG REQUIRED)

function(fenc_add_example name source)
    add_executable(${name} ${source})
    target_link_libraries(${name} PRIVATE ${ARGN})
    if(MSVC)
        target_compile_options(${name} PRIVATE /W4 /WX)
    else()
        target_compile_options(${name} PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    add_test(NAME ${name} COMMAND ${name})
endfunction()

enable_testing()

# 01: Always available (pure fenc::core, works even on lite builds)
fenc_add_example(01_core_basics 01_core_basics.cpp fenc::core)

# 02 & 03: Require libsodium backend
if(TARGET fenc::crypto_sodium)
    fenc_add_example(02_buffer_encrypt 02_buffer_encrypt.cpp fenc::crypto_sodium)
    fenc_add_example(03_password_mfa_stream 03_password_mfa_stream.cpp fenc::crypto_sodium)
else()
    message(STATUS "Skipping 02_buffer_encrypt, 03_password_mfa_stream (fenc::crypto_sodium not installed)")
endif()

# 04: Requires multi-recipient X-Wing envelope + libsodium backend
if(TARGET fenc::envelope AND TARGET fenc::crypto_sodium)
    fenc_add_example(04_xwing_envelope 04_xwing_envelope.cpp fenc::envelope fenc::crypto_sodium)
else()
    message(STATUS "Skipping 04_xwing_envelope (fenc::envelope or fenc::crypto_sodium not installed)")
endif()

# 05: Requires OpenSSL 3.5+ ML-DSA-65 signing + libsodium backend
if(TARGET fenc::sign AND TARGET fenc::crypto_sodium)
    fenc_add_example(05_mldsa65_sign 05_mldsa65_sign.cpp fenc::sign fenc::crypto_sodium)
else()
    message(STATUS "Skipping 05_mldsa65_sign (fenc::sign or fenc::crypto_sodium not installed)")
endif()

# 06: Requires archive + zstd compression + libsodium backend
if(TARGET fenc::archive AND TARGET fenc::compress AND TARGET fenc::crypto_sodium)
    fenc_add_example(06_archive_compress_encrypt 06_archive_compress_encrypt.cpp
        fenc::archive fenc::compress fenc::crypto_sodium)
else()
    message(STATUS "Skipping 06_archive_compress_encrypt (fenc::archive, fenc::compress, or fenc::crypto_sodium not installed)")
endif()

# 07: Requires C11 ABI wrapper
if(TARGET fenc::c_api)
    fenc_add_example(07_c_api_consumer 07_c_api_consumer.c fenc::c_api)
else()
    message(STATUS "Skipping 07_c_api_consumer (fenc::c_api not installed)")
endif()

# 08: Requires GF(2^8) Reed-Solomon erasure-coding layer
if(TARGET fenc::ecc)
    fenc_add_example(08_ecc_erasure 08_ecc_erasure.cpp fenc::ecc)
else()
    message(STATUS "Skipping 08_ecc_erasure (fenc::ecc not installed)")
endif()
