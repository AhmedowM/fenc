# cmake/io.cmake
# Optional atomic filesystem adapter (outside src/core/).

if(NOT FENC_WITH_SODIUM)
    message(FATAL_ERROR "FENC_BUILD_FS=ON requires FENC_WITH_SODIUM=ON")
endif()

add_library(fenc_io STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/io/file_io.cpp"
)
add_library(fenc::io ALIAS fenc_io)

target_link_libraries(fenc_io
    PUBLIC
        fenc::core
)

fenc_apply_cxx_flags(fenc_io)
