# cmake/ecc.cmake
# Optional pure C++23 GF(2^8) Reed-Solomon erasure-coding layer (strictly outside fenc_core).

add_library(fenc_ecc STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/ecc/ecc.cpp"
)
add_library(fenc::ecc ALIAS fenc_ecc)

target_link_libraries(fenc_ecc
    PUBLIC
        fenc::core
)

set_target_properties(fenc_ecc PROPERTIES
    POSITION_INDEPENDENT_CODE "${FENC_BUILD_SHARED_C_API}"
)

fenc_apply_cxx_flags(fenc_ecc)
