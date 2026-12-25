# cmake/crypto_sodium.cmake
# Discovers libsodium via:
#   1. Explicit FENC_SODIUM_ROOT (ideal for Android / WASM / cross-compiles)
#   2. unofficial-sodium (vcpkg)
#   3. libsodium CONFIG package
#   4. pkg-config (Linux / macOS / MSYS2)

if(DEFINED FENC_SODIUM_ROOT AND NOT FENC_SODIUM_ROOT STREQUAL "")
    find_path(_fenc_sodium_inc sodium.h
        PATHS "${FENC_SODIUM_ROOT}/include"
        NO_DEFAULT_PATH
        NO_CMAKE_FIND_ROOT_PATH
        REQUIRED
    )
    find_library(_fenc_sodium_lib NAMES sodium libsodium
        PATHS "${FENC_SODIUM_ROOT}/lib"
        NO_DEFAULT_PATH
        NO_CMAKE_FIND_ROOT_PATH
        REQUIRED
    )
    add_library(fenc_sodium_imported UNKNOWN IMPORTED)
    set_target_properties(fenc_sodium_imported PROPERTIES
        IMPORTED_LOCATION "${_fenc_sodium_lib}"
        INTERFACE_INCLUDE_DIRECTORIES "${_fenc_sodium_inc}"
    )
    set(_fenc_sodium_target fenc_sodium_imported)
    set(_fenc_sodium_mode "root")
    set(_fenc_sodium_link_expr "$<BUILD_INTERFACE:fenc_sodium_imported>")
    message(STATUS "fenc: using libsodium from FENC_SODIUM_ROOT (${_fenc_sodium_lib})")
else()
    find_package(unofficial-sodium CONFIG QUIET)
    if(TARGET unofficial-sodium::sodium)
        set(_fenc_sodium_target unofficial-sodium::sodium)
        set(_fenc_sodium_mode "vcpkg")
        message(STATUS "fenc: found libsodium via unofficial-sodium (vcpkg)")
    else()
        find_package(libsodium CONFIG QUIET)
        if(TARGET libsodium::libsodium)
            set(_fenc_sodium_target libsodium::libsodium)
            set(_fenc_sodium_mode "config")
            message(STATUS "fenc: found libsodium via libsodium CONFIG")
        else()
            find_package(PkgConfig QUIET)
            if(PkgConfig_FOUND)
                pkg_check_modules(LIBSODIUM QUIET IMPORTED_TARGET libsodium)
                if(TARGET PkgConfig::LIBSODIUM)
                    set(_fenc_sodium_target PkgConfig::LIBSODIUM)
                    set(_fenc_sodium_mode "pkgconfig")
                    message(STATUS "fenc: found libsodium via pkg-config")
                endif()
            endif()
        endif()
    endif()
endif()

if(NOT DEFINED _fenc_sodium_target)
    message(FATAL_ERROR
        "FENC_WITH_SODIUM=ON but libsodium was not found.\n"
        "Install libsodium via vcpkg (manifest: vcpkg.json), MSYS2/Homebrew/apt, "
        "pass -DFENC_SODIUM_ROOT=<prefix>, or configure with -DFENC_WITH_SODIUM=OFF."
    )
endif()

add_library(fenc_crypto_sodium STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/crypto_sodium/sodium_backend.cpp"
)
add_library(fenc::crypto_sodium ALIAS fenc_crypto_sodium)

if(NOT DEFINED _fenc_sodium_link_expr)
    set(_fenc_sodium_link_expr "${_fenc_sodium_target}")
endif()

target_link_libraries(fenc_crypto_sodium
    PUBLIC
        fenc::core
    PRIVATE
        ${_fenc_sodium_link_expr}
)

set_target_properties(fenc_crypto_sodium PROPERTIES
    POSITION_INDEPENDENT_CODE "${FENC_BUILD_SHARED_C_API}"
)

fenc_apply_cxx_flags(fenc_crypto_sodium)
