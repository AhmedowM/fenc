# cmake/seekable.cmake
# Optional seekable / random-access & parallel chunked AEAD layer (strictly outside fenc_core).

find_package(Threads REQUIRED)

add_library(fenc_seekable STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/seekable/seekable.cpp"
)
add_library(fenc::seekable ALIAS fenc_seekable)

target_link_libraries(fenc_seekable
    PUBLIC
        fenc::core
    PRIVATE
        Threads::Threads
)

set_target_properties(fenc_seekable PROPERTIES
    POSITION_INDEPENDENT_CODE "${FENC_BUILD_SHARED_C_API}"
)

fenc_apply_cxx_flags(fenc_seekable)
