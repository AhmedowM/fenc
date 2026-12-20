# cmake/cli.cmake
# Optional minimal desktop CLI (outside src/core/).

if(NOT FENC_BUILD_FS)
    message(FATAL_ERROR "FENC_BUILD_CLI=ON requires FENC_BUILD_FS=ON (and FENC_WITH_SODIUM=ON)")
endif()

add_executable(fenc_cli
    "${CMAKE_CURRENT_SOURCE_DIR}/src/cli/main.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/cli/prompt.cpp"
)
set_target_properties(fenc_cli PROPERTIES OUTPUT_NAME "fenc")

target_link_libraries(fenc_cli
    PRIVATE
        fenc::io
        fenc::crypto_sodium
)

fenc_apply_cxx_flags(fenc_cli)
