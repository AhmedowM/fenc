# cmake/archive.cmake
# Optional Entry-Stream directory/archive framing layer (strictly outside fenc_core).

add_library(fenc_archive STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/archive/archive.cpp"
)
add_library(fenc::archive ALIAS fenc_archive)

target_link_libraries(fenc_archive
    PUBLIC
        fenc::core
)

set_target_properties(fenc_archive PROPERTIES
    POSITION_INDEPENDENT_CODE "${FENC_BUILD_SHARED_C_API}"
)

fenc_apply_cxx_flags(fenc_archive)
