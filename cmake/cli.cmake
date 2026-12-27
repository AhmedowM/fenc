# cmake/cli.cmake
# Optional minimal desktop CLI (outside src/core/), selected per platform.

if(NOT FENC_BUILD_FS)
    message(FATAL_ERROR "FENC_BUILD_CLI=ON requires FENC_BUILD_FS=ON (and FENC_WITH_SODIUM=ON)")
endif()

if(WIN32)
    set(_fenc_cli_prompt "${CMAKE_CURRENT_SOURCE_DIR}/src/cli/prompt_win32.cpp")
else()
    set(_fenc_cli_prompt "${CMAKE_CURRENT_SOURCE_DIR}/src/cli/prompt_posix.cpp")
endif()

add_executable(fenc_cli
    "${CMAKE_CURRENT_SOURCE_DIR}/src/cli/main.cpp"
    "${_fenc_cli_prompt}"
)
set_target_properties(fenc_cli PROPERTIES OUTPUT_NAME "fenc")
if(APPLE)
    set_target_properties(fenc_cli PROPERTIES INSTALL_RPATH "@executable_path/../lib")
elseif(UNIX)
    set_target_properties(fenc_cli PROPERTIES INSTALL_RPATH "$ORIGIN/../lib")
endif()

target_link_libraries(fenc_cli
    PRIVATE
        fenc::io
        fenc::crypto_sodium
)

if(TARGET fenc_sign_openssl)
    target_link_libraries(fenc_cli PRIVATE fenc::sign)
    target_compile_definitions(fenc_cli PRIVATE FENC_CLI_HAS_SIGN=1)
endif()
if(TARGET fenc_mlkem_openssl)
    target_link_libraries(fenc_cli PRIVATE fenc::mlkem)
    target_compile_definitions(fenc_cli PRIVATE FENC_CLI_HAS_MLKEM=1)
endif()
if(TARGET fenc_compress)
    target_link_libraries(fenc_cli PRIVATE fenc::compress ${_fenc_zstd_target})
    target_compile_definitions(fenc_cli PRIVATE FENC_CLI_HAS_COMPRESS=1)
endif()
if(TARGET fenc_envelope)
    target_link_libraries(fenc_cli PRIVATE fenc::envelope)
    target_compile_definitions(fenc_cli PRIVATE FENC_CLI_HAS_ENVELOPE=1)
endif()
if(TARGET fenc_archive)
    target_link_libraries(fenc_cli PRIVATE fenc::archive)
    target_compile_definitions(fenc_cli PRIVATE FENC_CLI_HAS_ARCHIVE=1)
endif()
if(TARGET fenc_ecc)
    target_link_libraries(fenc_cli PRIVATE fenc::ecc)
    target_compile_definitions(fenc_cli PRIVATE FENC_CLI_HAS_ECC=1)
endif()
if(TARGET fenc_seekable)
    target_link_libraries(fenc_cli PRIVATE fenc::seekable)
    target_compile_definitions(fenc_cli PRIVATE FENC_CLI_HAS_SEEKABLE=1)
endif()
if(TARGET fenc_async)
    target_link_libraries(fenc_cli PRIVATE fenc::async)
    target_compile_definitions(fenc_cli PRIVATE FENC_CLI_HAS_ASYNC=1)
endif()

fenc_apply_cxx_flags(fenc_cli)
