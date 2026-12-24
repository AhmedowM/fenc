# cmake/crypto_sodium.cmake
# Discovers libsodium via vcpkg / CMake config / pkg-config (no fork FetchContent).

find_package(unofficial-sodium CONFIG QUIET)
if(TARGET unofficial-sodium::sodium)
    set(_fenc_sodium_target unofficial-sodium::sodium)
    message(STATUS "fenc: found libsodium via unofficial-sodium (vcpkg)")
else()
    find_package(libsodium CONFIG QUIET)
    if(TARGET libsodium::libsodium)
        set(_fenc_sodium_target libsodium::libsodium)
        message(STATUS "fenc: found libsodium via libsodium CONFIG")
    else()
        find_package(PkgConfig QUIET)
        if(PkgConfig_FOUND)
            pkg_check_modules(LIBSODIUM QUIET IMPORTED_TARGET libsodium)
            if(TARGET PkgConfig::LIBSODIUM)
                set(_fenc_sodium_target PkgConfig::LIBSODIUM)
                message(STATUS "fenc: found libsodium via pkg-config")
            endif()
        endif()
    endif()
endif()

if(NOT DEFINED _fenc_sodium_target)
    message(FATAL_ERROR
        "FENC_WITH_SODIUM=ON but libsodium was not found.\n"
        "Install libsodium via vcpkg (manifest: vcpkg.json), MSYS2/Homebrew/apt, "
        "or configure with -DFENC_WITH_SODIUM=OFF to build pure core only."
    )
endif()

add_library(fenc_crypto_sodium STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_sodium/sodium_backend.cpp"
)
add_library(fenc::crypto_sodium ALIAS fenc_crypto_sodium)

target_link_libraries(fenc_crypto_sodium
    PUBLIC
        fenc::core
    PRIVATE
        ${_fenc_sodium_target}
)

set_target_properties(fenc_crypto_sodium PROPERTIES
    POSITION_INDEPENDENT_CODE "${FENC_BUILD_SHARED_C_API}"
)

fenc_apply_cxx_flags(fenc_crypto_sodium)
