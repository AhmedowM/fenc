# cmake/io.cmake
# Optional atomic filesystem adapter (outside src/core/), selected per platform.

if(NOT FENC_WITH_SODIUM)
    message(FATAL_ERROR "FENC_BUILD_FS=ON requires FENC_WITH_SODIUM=ON")
endif()

find_package(Threads REQUIRED)

if(WIN32)
    set(_fenc_io_platform "${CMAKE_CURRENT_SOURCE_DIR}/src/io/platform_win32.cpp")
else()
    set(_fenc_io_platform "${CMAKE_CURRENT_SOURCE_DIR}/src/io/platform_posix.cpp")
endif()

add_library(fenc_io STATIC
    "${_fenc_io_platform}"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/io/pipeline.cpp"
)
add_library(fenc::io ALIAS fenc_io)

target_link_libraries(fenc_io
    PUBLIC
        fenc::core
    PRIVATE
        Threads::Threads
)

set_target_properties(fenc_io PROPERTIES
    POSITION_INDEPENDENT_CODE "${FENC_BUILD_SHARED_C_API}"
)

fenc_apply_cxx_flags(fenc_io)
