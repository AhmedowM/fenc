# cmake/envelope.cmake
# Optional multi-recipient hybrid PQ X-Wing envelope layer (strictly outside fenc_core).

add_library(fenc_envelope STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/envelope/envelope.cpp"
)
add_library(fenc::envelope ALIAS fenc_envelope)

target_link_libraries(fenc_envelope
    PUBLIC
        fenc::core
)

set_target_properties(fenc_envelope PROPERTIES
    POSITION_INDEPENDENT_CODE "${FENC_BUILD_SHARED_C_API}"
)

fenc_apply_cxx_flags(fenc_envelope)
