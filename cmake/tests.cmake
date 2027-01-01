# cmake/tests.cmake
# CTest suites and automated architecture boundary gates.

enable_testing()

# 1. Automated static boundary gate for src/core/
add_test(
    NAME check_core_boundary
    COMMAND "${CMAKE_COMMAND}"
        "-DCORE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/src/core"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tools/check_core.cmake"
)

# 2. Link-only boundary verification (links strictly fenc::core)
add_executable(core_no_io
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/core_no_io.cpp"
)
target_link_libraries(core_no_io PRIVATE fenc::core)
fenc_apply_cxx_flags(core_no_io)
add_test(NAME core_no_io COMMAND core_no_io)

# 3. Core unit tests
add_executable(test_core
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_core.cpp"
)
target_link_libraries(test_core PRIVATE fenc::core)
fenc_apply_cxx_flags(test_core)
add_test(NAME test_core COMMAND test_core)

# 3b. Pure core Base64 / ASCII armor tests
add_executable(test_armor
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_armor.cpp"
)
target_link_libraries(test_armor PRIVATE fenc::core)
fenc_apply_cxx_flags(test_armor)
add_test(NAME test_armor COMMAND test_armor)

# 4. Codec, header, and framing tests (uses private src/core/ headers)
add_executable(test_codec
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_codec.cpp"
)
target_include_directories(test_codec PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/core")
target_link_libraries(test_codec PRIVATE fenc::core)
fenc_apply_cxx_flags(test_codec)
add_test(NAME test_codec COMMAND test_codec)

# 5. Streaming engine and buffer API tests (fake CryptoPort, zero external deps)
add_executable(test_stream
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_stream.cpp"
)
target_link_libraries(test_stream PRIVATE fenc::core)
fenc_apply_cxx_flags(test_stream)
add_test(NAME test_stream COMMAND test_stream)

# 6. libsodium backend real-crypto tests & RFC 7693 BLAKE2b-256 KAT
if(FENC_WITH_SODIUM)
    add_executable(test_sodium
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_sodium.cpp"
    )
    target_link_libraries(test_sodium PRIVATE fenc::sodium)
    fenc_apply_cxx_flags(test_sodium)
    add_test(NAME test_sodium COMMAND test_sodium)

    add_executable(test_messaging
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_messaging.cpp"
    )
    target_link_libraries(test_messaging PRIVATE fenc::sodium)
    fenc_apply_cxx_flags(test_messaging)
    add_test(NAME test_messaging COMMAND test_messaging)

    add_executable(test_session
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_session.cpp"
    )
    target_link_libraries(test_session PRIVATE fenc::sodium)
    fenc_apply_cxx_flags(test_session)
    add_test(NAME test_session COMMAND test_session)

    add_executable(test_interop
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_interop.cpp"
    )
    target_link_libraries(test_interop PRIVATE fenc::sodium)
    if(TARGET fenc_openssl)
        target_compile_definitions(test_interop PRIVATE FENC_INTEROP_HAS_OPENSSL=1)
    endif()
    if(FENC_BUILD_FS AND TARGET fenc_ext)
        target_link_libraries(test_interop PRIVATE fenc::ext)
        target_compile_definitions(test_interop PRIVATE FENC_INTEROP_HAS_FS=1)
    endif()
    if(TARGET fenc_c_api)
        target_link_libraries(test_interop PRIVATE fenc::c_api)
        target_compile_definitions(test_interop PRIVATE FENC_INTEROP_HAS_C_API=1)
    endif()
    fenc_apply_cxx_flags(test_interop)
    add_test(NAME test_interop COMMAND test_interop)

    add_executable(test_golden_vectors
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_golden_vectors.cpp"
    )
    target_link_libraries(test_golden_vectors PRIVATE fenc::sodium)
    if(TARGET fenc_ext)
        target_link_libraries(test_golden_vectors PRIVATE fenc::ext)
    endif()
    if(FENC_BUILD_SEEKABLE AND TARGET fenc_ext)
        target_compile_definitions(test_golden_vectors PRIVATE FENC_GOLDEN_HAS_SEEKABLE=1)
    endif()
    if(FENC_BUILD_ENVELOPE AND TARGET fenc_ext)
        target_compile_definitions(test_golden_vectors PRIVATE FENC_GOLDEN_HAS_ENVELOPE=1)
    endif()
    if(FENC_BUILD_ARCHIVE AND TARGET fenc_ext)
        target_compile_definitions(test_golden_vectors PRIVATE FENC_GOLDEN_HAS_ARCHIVE=1)
    endif()
    if(TARGET fenc_openssl)
        target_link_libraries(test_golden_vectors PRIVATE fenc::openssl)
        target_compile_definitions(test_golden_vectors PRIVATE FENC_GOLDEN_HAS_OPENSSL=1)
    endif()
    fenc_apply_cxx_flags(test_golden_vectors)
    add_test(
        NAME test_golden_vectors
        COMMAND test_golden_vectors "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors"
    )
endif()

# 7. Secondary C ABI smoke test (compiled as strict pure C11)
if(FENC_BUILD_C_API)
    enable_language(C)
    add_executable(test_c_api
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_c_api.c"
    )
    set_target_properties(test_c_api PROPERTIES
        C_STANDARD 11
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
    )
    target_link_libraries(test_c_api PRIVATE fenc::c_api)
    if(TARGET fenc_openssl)
        target_compile_definitions(test_c_api PRIVATE FENC_TEST_EXPECT_SIGN=1 FENC_TEST_EXPECT_MLKEM=1)
    endif()
    if(TARGET fenc_ext AND FENC_BUILD_ENVELOPE)
        target_compile_definitions(test_c_api PRIVATE FENC_TEST_EXPECT_ENVELOPE=1)
    endif()
    if(TARGET fenc_zstd)
        target_compile_definitions(test_c_api PRIVATE FENC_TEST_EXPECT_COMPRESS=1)
    endif()
    if(TARGET fenc_ext AND FENC_BUILD_ECC)
        target_compile_definitions(test_c_api PRIVATE FENC_TEST_EXPECT_ECC=1)
    endif()
    if(TARGET fenc_ext AND FENC_BUILD_SEEKABLE)
        target_compile_definitions(test_c_api PRIVATE FENC_TEST_EXPECT_SEEKABLE=1)
    endif()
    if(NOT EMSCRIPTEN)
        find_package(Threads REQUIRED)
        target_link_libraries(test_c_api PRIVATE Threads::Threads)
    endif()
    if(MSVC)
        target_compile_options(test_c_api PRIVATE /W4 /WX)
    else()
        target_compile_options(test_c_api PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    add_test(NAME test_c_api COMMAND test_c_api)
endif()

# 8. Optional atomic filesystem adapter tests
if(FENC_BUILD_FS)
    add_executable(test_io
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_io.cpp"
    )
    target_link_libraries(test_io PRIVATE fenc::ext fenc::sodium)
    fenc_apply_cxx_flags(test_io)
    add_test(NAME test_io COMMAND test_io)
endif()

# 8b. Optional Entry-Stream archive layer tests
if(FENC_BUILD_ARCHIVE AND FENC_WITH_SODIUM)
    add_executable(test_archive
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_archive.cpp"
    )
    target_link_libraries(test_archive PRIVATE fenc::ext fenc::sodium)
    fenc_apply_cxx_flags(test_archive)
    add_test(NAME test_archive COMMAND test_archive)
endif()

# 8c. Optional multi-recipient X-Wing envelope tests
if(FENC_BUILD_ENVELOPE AND FENC_WITH_SODIUM)
    add_executable(test_envelope
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_envelope.cpp"
    )
    target_link_libraries(test_envelope PRIVATE fenc::ext fenc::sodium)
    fenc_apply_cxx_flags(test_envelope)
    add_test(NAME test_envelope COMMAND test_envelope)
endif()

# 8d. Optional PQ signature (ML-DSA-65, SLH-DSA-SHA2-128f) and ML-KEM-1024 tests (OpenSSL 3.5+)
if(FENC_WITH_OPENSSL AND FENC_WITH_SODIUM)
    add_executable(test_sign
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_sign.cpp"
    )
    target_link_libraries(test_sign PRIVATE fenc::openssl fenc::sodium)
    fenc_apply_cxx_flags(test_sign)
    add_test(NAME test_sign COMMAND test_sign)
endif()

# 8d2. Optional AES-256-GCM / Argon2id / BLAKE2b-256 CryptoPort backend tests
if(FENC_WITH_OPENSSL)
    add_executable(test_openssl_backend
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_openssl_backend.cpp"
    )
    target_include_directories(test_openssl_backend PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_openssl")
    target_link_libraries(test_openssl_backend PRIVATE fenc::openssl)
    if(FENC_WITH_SODIUM)
        target_link_libraries(test_openssl_backend PRIVATE fenc::sodium)
        target_compile_definitions(test_openssl_backend PRIVATE FENC_TEST_HAS_DEFAULT_BACKEND=1)
    endif()
    fenc_apply_cxx_flags(test_openssl_backend)
    add_test(NAME test_openssl_backend COMMAND test_openssl_backend)
endif()

# 8e. Optional streaming zstd compression tests
if(FENC_WITH_ZSTD AND FENC_WITH_SODIUM)
    add_executable(test_compress
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_compress.cpp"
    )
    target_link_libraries(test_compress PRIVATE fenc::zstd fenc::sodium)
    fenc_apply_cxx_flags(test_compress)
    add_test(NAME test_compress COMMAND test_compress)
endif()

# 8f. Optional pure C++23 GF(2^8) Reed-Solomon erasure-coding tests
if(FENC_BUILD_ECC)
    add_executable(test_ecc
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_ecc.cpp"
    )
    target_link_libraries(test_ecc PRIVATE fenc::ext)
    fenc_apply_cxx_flags(test_ecc)
    add_test(NAME test_ecc COMMAND test_ecc)
endif()

# 8g. Optional seekable / parallel chunked AEAD tests
if(FENC_BUILD_SEEKABLE AND FENC_WITH_SODIUM)
    add_executable(test_seekable
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_seekable.cpp"
    )
    target_link_libraries(test_seekable PRIVATE fenc::ext fenc::sodium)
    fenc_apply_cxx_flags(test_seekable)
    add_test(NAME test_seekable COMMAND test_seekable)
endif()

# 8h. Optional ThreadPoolExecutor and async offload tests
if(FENC_BUILD_ASYNC AND FENC_WITH_SODIUM)
    add_executable(test_async
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_async.cpp"
    )
    target_link_libraries(test_async PRIVATE fenc::ext fenc::sodium)
    if(FENC_BUILD_SEEKABLE)
        target_compile_definitions(test_async PRIVATE FENC_TEST_ASYNC_HAS_SEEKABLE=1)
    endif()
    if(FENC_BUILD_ECC)
        target_compile_definitions(test_async PRIVATE FENC_TEST_ASYNC_HAS_ECC=1)
    endif()
    if(FENC_BUILD_ENVELOPE)
        target_compile_definitions(test_async PRIVATE FENC_TEST_ASYNC_HAS_ENVELOPE=1)
    endif()
    fenc_apply_cxx_flags(test_async)
    add_test(NAME test_async COMMAND test_async)
endif()

# 9. Optional desktop CLI smoke tests
if(FENC_BUILD_CLI)
    add_test(NAME cli_version COMMAND fenc_cli --version)
    add_test(NAME cli_help COMMAND fenc_cli --help)
    add_test(NAME cli_selftest COMMAND fenc_cli selftest)
    add_test(NAME cli_unknown_arg COMMAND fenc_cli --nope)
    set_tests_properties(cli_unknown_arg PROPERTIES WILL_FAIL TRUE)
    add_test(
        NAME cli_e2e
        COMMAND "${CMAKE_COMMAND}"
            "-DFENC_EXE=$<TARGET_FILE:fenc_cli>"
            "-DWORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/cli_e2e_tmp"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cli_e2e.cmake"
    )
endif()
