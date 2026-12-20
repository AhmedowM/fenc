# cmake/c_api.cmake
# Secondary extern "C" ABI wrapper over the first-class C++23 API.

if(NOT FENC_WITH_SODIUM)
    message(FATAL_ERROR "FENC_BUILD_C_API=ON requires FENC_WITH_SODIUM=ON")
endif()

add_library(fenc_c_api STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/api/fenc_api.cpp"
)
add_library(fenc::c_api ALIAS fenc_c_api)

target_link_libraries(fenc_c_api
    PUBLIC
        fenc::crypto_sodium
)

fenc_apply_cxx_flags(fenc_c_api)
