# cmake/install.cmake
# Install and CMake package-config export rules for downstream find_package(fenc).
# Ships 6 clean library targets (plus the fenc::fenc C++23 umbrella INTERFACE target):
#   fenc::core    (fenc_core.lib    / libfenc_core.a)
#   fenc::sodium  (fenc_sodium.lib  / libfenc_sodium.a)
#   fenc::openssl (fenc_openssl.lib / libfenc_openssl.a)
#   fenc::zstd    (fenc_zstd.lib    / libfenc_zstd.a)
#   fenc::ext     (fenc_ext.lib     / libfenc_ext.a)
#   fenc::c_api   (fenc.dll+fenc.lib / libfenc.{so,dylib,a})

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(_fenc_install_targets fenc_core)
set_target_properties(fenc_core PROPERTIES EXPORT_NAME core)

if(TARGET fenc_sodium)
    list(APPEND _fenc_install_targets fenc_sodium)
    set_target_properties(fenc_sodium PROPERTIES EXPORT_NAME sodium)
endif()
if(TARGET fenc_openssl)
    list(APPEND _fenc_install_targets fenc_openssl)
    set_target_properties(fenc_openssl PROPERTIES EXPORT_NAME openssl)
endif()
if(TARGET fenc_zstd)
    list(APPEND _fenc_install_targets fenc_zstd)
    set_target_properties(fenc_zstd PROPERTIES EXPORT_NAME zstd)
endif()
if(TARGET fenc_ext)
    list(APPEND _fenc_install_targets fenc_ext)
    set_target_properties(fenc_ext PROPERTIES EXPORT_NAME ext)
endif()
if(TARGET fenc_c_api)
    list(APPEND _fenc_install_targets fenc_c_api)
    set_target_properties(fenc_c_api PROPERTIES EXPORT_NAME c_api)
endif()

# Convenience umbrella INTERFACE target linking all built C++23 library targets.
# Excludes fenc_c_api (secondary C ABI) and fenc_cli (executable).
add_library(fenc_all INTERFACE)
add_library(fenc::fenc ALIAS fenc_all)
set_target_properties(fenc_all PROPERTIES EXPORT_NAME fenc)
target_link_libraries(fenc_all INTERFACE fenc::core)
foreach(_fenc_cpp_tgt IN ITEMS fenc_sodium fenc_openssl fenc_zstd fenc_ext)
    if(TARGET ${_fenc_cpp_tgt})
        target_link_libraries(fenc_all INTERFACE ${_fenc_cpp_tgt})
    endif()
endforeach()
list(APPEND _fenc_install_targets fenc_all)

install(TARGETS ${_fenc_install_targets}
    EXPORT fencTargets
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)

if(TARGET fenc_cli)
    install(TARGETS fenc_cli
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
    )
endif()

# Install vcpkg runtime DLLs on Windows so Release packages are self-contained.
if(WIN32 AND DEFINED _VCPKG_INSTALLED_DIR AND DEFINED VCPKG_TARGET_TRIPLET)
    set(_fenc_vcpkg_bin "${_VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin")
    if(FENC_WITH_SODIUM AND EXISTS "${_fenc_vcpkg_bin}/libsodium.dll")
        install(FILES "${_fenc_vcpkg_bin}/libsodium.dll"
            DESTINATION "${CMAKE_INSTALL_BINDIR}"
            CONFIGURATIONS Release RelWithDebInfo MinSizeRel
        )
    endif()
    if(FENC_WITH_OPENSSL)
        set(_fenc_openssl_dlls "")
        if(DEFINED OPENSSL_ROOT_DIR AND NOT OPENSSL_ROOT_DIR STREQUAL "")
            file(TO_CMAKE_PATH "${OPENSSL_ROOT_DIR}" _fenc_ossl_root)
            if(EXISTS "${_fenc_ossl_root}/bin")
                file(GLOB _fenc_openssl_dlls "${_fenc_ossl_root}/bin/libcrypto-*.dll")
            endif()
        endif()
        if(NOT _fenc_openssl_dlls)
            file(GLOB _fenc_openssl_dlls "${_fenc_vcpkg_bin}/libcrypto-*.dll")
        endif()
        if(_fenc_openssl_dlls)
            install(FILES ${_fenc_openssl_dlls}
                DESTINATION "${CMAKE_INSTALL_BINDIR}"
                CONFIGURATIONS Release RelWithDebInfo MinSizeRel
            )
        endif()
    endif()
    if(FENC_WITH_ZSTD AND EXISTS "${_fenc_vcpkg_bin}/zstd.dll")
        install(FILES "${_fenc_vcpkg_bin}/zstd.dll"
            DESTINATION "${CMAKE_INSTALL_BINDIR}"
            CONFIGURATIONS Release RelWithDebInfo MinSizeRel
        )
    endif()
elseif(WIN32 AND FENC_WITH_SODIUM AND DEFINED VCPKG_SODIUM_LIBRARY_RELEASE)
    get_filename_component(_fenc_sodium_lib_dir "${VCPKG_SODIUM_LIBRARY_RELEASE}" DIRECTORY)
    if(EXISTS "${_fenc_sodium_lib_dir}/../bin/libsodium.dll")
        install(FILES "${_fenc_sodium_lib_dir}/../bin/libsodium.dll"
            DESTINATION "${CMAKE_INSTALL_BINDIR}"
            CONFIGURATIONS Release RelWithDebInfo MinSizeRel
        )
    endif()
endif()

set(FENC_EXPORT_SODIUM_MODE "")
if(DEFINED _fenc_sodium_mode)
    set(FENC_EXPORT_SODIUM_MODE "${_fenc_sodium_mode}")
endif()
set(FENC_EXPORT_SODIUM_LIB_NAME "")
if(DEFINED FENC_SODIUM_ROOT AND NOT FENC_SODIUM_ROOT STREQUAL ""
   AND DEFINED _fenc_sodium_lib)
    get_filename_component(FENC_EXPORT_SODIUM_LIB_NAME "${_fenc_sodium_lib}" NAME)
    install(FILES "${_fenc_sodium_lib}"
        DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    )
endif()

set(FENC_EXPORT_WITH_OPENSSL OFF)
if(TARGET fenc_openssl)
    set(FENC_EXPORT_WITH_OPENSSL ON)
endif()

set(FENC_EXPORT_ZSTD_MODE "")
if(TARGET fenc_zstd AND DEFINED _fenc_zstd_mode)
    set(FENC_EXPORT_ZSTD_MODE "${_fenc_zstd_mode}")
endif()

set(FENC_EXPORT_EXT_THREADS OFF)
if(DEFINED _fenc_ext_needs_threads AND _fenc_ext_needs_threads)
    set(FENC_EXPORT_EXT_THREADS ON)
endif()

set(FENC_EXPORT_BUILD_FS "${FENC_BUILD_FS}")
set(FENC_EXPORT_BUILD_ARCHIVE "${FENC_BUILD_ARCHIVE}")
set(FENC_EXPORT_BUILD_ENVELOPE "${FENC_BUILD_ENVELOPE}")
set(FENC_EXPORT_BUILD_ECC "${FENC_BUILD_ECC}")
set(FENC_EXPORT_BUILD_SEEKABLE "${FENC_BUILD_SEEKABLE}")
set(FENC_EXPORT_BUILD_ASYNC "${FENC_BUILD_ASYNC}")

install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc.hpp"
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
)

if(TARGET fenc_c_api)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc.h"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
    )
endif()

install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc"
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
    FILES_MATCHING
    PATTERN "*.hpp"
    PATTERN "io.hpp" EXCLUDE
    PATTERN "archive.hpp" EXCLUDE
    PATTERN "envelope.hpp" EXCLUDE
    PATTERN "sign.hpp" EXCLUDE
    PATTERN "mlkem.hpp" EXCLUDE
    PATTERN "compress.hpp" EXCLUDE
    PATTERN "ecc.hpp" EXCLUDE
    PATTERN "seekable.hpp" EXCLUDE
    PATTERN "async.hpp" EXCLUDE
)

if(FENC_BUILD_FS)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/io.hpp"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/fenc"
    )
endif()
if(FENC_BUILD_ARCHIVE)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/archive.hpp"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/fenc"
    )
endif()
if(FENC_BUILD_ENVELOPE)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/envelope.hpp"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/fenc"
    )
endif()
if(TARGET fenc_openssl)
    install(FILES
        "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/sign.hpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/mlkem.hpp"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/fenc"
    )
endif()
if(TARGET fenc_zstd)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/compress.hpp"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/fenc"
    )
endif()
if(FENC_BUILD_ECC)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/ecc.hpp"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/fenc"
    )
endif()
if(FENC_BUILD_SEEKABLE)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/seekable.hpp"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/fenc"
    )
endif()
if(FENC_BUILD_ASYNC)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/async.hpp"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/fenc"
    )
endif()

install(FILES "${CMAKE_CURRENT_BINARY_DIR}/generated/fenc/version.hpp"
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/fenc"
)

install(EXPORT fencTargets
    FILE fencTargets.cmake
    NAMESPACE fenc::
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/fenc"
)

configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/fencConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/fencConfig.cmake"
    INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/fenc"
)

write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/fencConfigVersion.cmake"
    VERSION "${FENC_RESOLVED_VERSION}"
    COMPATIBILITY SameMajorVersion
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/fencConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/fencConfigVersion.cmake"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/fenc"
)

# Install license and README into docdir so binary distributions comply with MIT license.
install(FILES
    "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE"
    "${CMAKE_CURRENT_SOURCE_DIR}/README.md"
    DESTINATION "${CMAKE_INSTALL_DOCDIR}"
)

# Generate and install relocatable pkg-config file (fenc.pc) for non-CMake C11 ABI consumers.
if(TARGET fenc_c_api)
    if(FENC_BUILD_SHARED_C_API)
        set(FENC_PC_CFLAGS " -DFENC_SHARED_LIB")
        set(FENC_PC_LIBS_PRIVATE "")
    else()
        set(FENC_PC_CFLAGS "")
        set(_fenc_pc_priv "-lfenc_sodium -lfenc_core -lsodium")
        if(TARGET fenc_openssl)
            string(APPEND _fenc_pc_priv " -lfenc_openssl -lcrypto")
        endif()
        if(TARGET fenc_zstd)
            string(APPEND _fenc_pc_priv " -lfenc_zstd -lzstd")
        endif()
        if(TARGET fenc_ext)
            string(APPEND _fenc_pc_priv " -lfenc_ext")
            if(_fenc_ext_needs_threads)
                string(APPEND _fenc_pc_priv " -pthread")
            endif()
        endif()
        set(FENC_PC_LIBS_PRIVATE "${_fenc_pc_priv}")
    endif()
    configure_file(
        "${CMAKE_CURRENT_SOURCE_DIR}/cmake/fenc.pc.in"
        "${CMAKE_CURRENT_BINARY_DIR}/fenc.pc"
        @ONLY
    )
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/fenc.pc"
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig"
    )
endif()
