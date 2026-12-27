# cmake/c_api.cmake
# Secondary extern "C" ABI wrapper over the first-class C++23 API.
# Supports STATIC (default) or SHARED (when FENC_BUILD_SHARED_C_API=ON).

if(NOT FENC_WITH_SODIUM)
    message(FATAL_ERROR "FENC_BUILD_C_API=ON requires FENC_WITH_SODIUM=ON")
endif()

if(FENC_BUILD_SHARED_C_API)
    set(_fenc_c_api_type SHARED)
else()
    set(_fenc_c_api_type STATIC)
endif()

add_library(fenc_c_api ${_fenc_c_api_type}
    "${CMAKE_CURRENT_SOURCE_DIR}/src/api/fenc_api.cpp"
)
add_library(fenc::c_api ALIAS fenc_c_api)

target_include_directories(fenc_c_api
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/generated>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

if(FENC_BUILD_SHARED_C_API)
    # Shared C ABI encapsulates the C++23 static libraries internally so pure C
    # consumers do not transitively pull in C++ static archives or cxx_std_23.
    target_link_libraries(fenc_c_api
        PRIVATE
            fenc::crypto_sodium
    )
else()
    target_link_libraries(fenc_c_api
        PUBLIC
            fenc::crypto_sodium
    )
endif()

if(TARGET fenc_sign_openssl)
    target_link_libraries(fenc_c_api PRIVATE fenc::sign)
    target_compile_definitions(fenc_c_api PRIVATE FENC_C_API_HAS_SIGN=1)
endif()
if(TARGET fenc_mlkem_openssl)
    target_link_libraries(fenc_c_api PRIVATE fenc::mlkem)
    target_compile_definitions(fenc_c_api PRIVATE FENC_C_API_HAS_MLKEM=1)
endif()
if(TARGET fenc_envelope)
    target_link_libraries(fenc_c_api PRIVATE fenc::envelope)
    target_compile_definitions(fenc_c_api PRIVATE FENC_C_API_HAS_ENVELOPE=1)
endif()
if(TARGET fenc_compress)
    target_link_libraries(fenc_c_api PRIVATE fenc::compress)
    target_compile_definitions(fenc_c_api PRIVATE FENC_C_API_HAS_COMPRESS=1)
endif()
if(TARGET fenc_ecc)
    target_link_libraries(fenc_c_api PRIVATE fenc::ecc)
    target_compile_definitions(fenc_c_api PRIVATE FENC_C_API_HAS_ECC=1)
endif()
if(TARGET fenc_seekable)
    target_link_libraries(fenc_c_api PRIVATE fenc::seekable)
    target_compile_definitions(fenc_c_api PRIVATE FENC_C_API_HAS_SEEKABLE=1)
endif()

set_target_properties(fenc_c_api PROPERTIES
    OUTPUT_NAME "fenc"
)

if(FENC_BUILD_SHARED_C_API)
    target_compile_definitions(fenc_c_api
        PUBLIC  FENC_SHARED_LIB
        PRIVATE FENC_EXPORTS
    )
    set_target_properties(fenc_c_api PROPERTIES
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON
        VERSION "${FENC_RESOLVED_VERSION}"
        SOVERSION "${PROJECT_VERSION_MAJOR}"
    )
    if(APPLE)
        set_target_properties(fenc_c_api PROPERTIES
            INSTALL_RPATH "@loader_path"
        )
    elseif(UNIX)
        set_target_properties(fenc_c_api PROPERTIES
            INSTALL_RPATH "$ORIGIN"
        )
    endif()
endif()

fenc_apply_cxx_flags(fenc_c_api)
if(FENC_BUILD_SHARED_C_API)
    # The shared C ABI header (fenc.h) is pure C11: do not leak C++23 compile
    # features into pure C consumers.
    target_compile_features(fenc_c_api PRIVATE cxx_std_23)
    set_property(TARGET fenc_c_api PROPERTY INTERFACE_COMPILE_FEATURES "")
endif()
