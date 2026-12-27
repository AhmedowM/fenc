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
        fenc::ext
        fenc::sodium
)

if(TARGET fenc_openssl)
    target_link_libraries(fenc_cli PRIVATE fenc::openssl)
    target_compile_definitions(fenc_cli PRIVATE FENC_CLI_HAS_SIGN=1 FENC_CLI_HAS_MLKEM=1)
endif()
if(TARGET fenc_zstd)
    target_link_libraries(fenc_cli PRIVATE fenc::zstd)
    target_compile_definitions(fenc_cli PRIVATE FENC_CLI_HAS_COMPRESS=1)
endif()
if(FENC_BUILD_ENVELOPE)
    target_compile_definitions(fenc_cli PRIVATE FENC_CLI_HAS_ENVELOPE=1)
endif()
if(FENC_BUILD_ARCHIVE)
    target_compile_definitions(fenc_cli PRIVATE FENC_CLI_HAS_ARCHIVE=1)
endif()
if(FENC_BUILD_ECC)
    target_compile_definitions(fenc_cli PRIVATE FENC_CLI_HAS_ECC=1)
endif()
if(FENC_BUILD_SEEKABLE)
    target_compile_definitions(fenc_cli PRIVATE FENC_CLI_HAS_SEEKABLE=1)
endif()
if(FENC_BUILD_ASYNC)
    target_compile_definitions(fenc_cli PRIVATE FENC_CLI_HAS_ASYNC=1)
endif()

fenc_apply_cxx_flags(fenc_cli)
