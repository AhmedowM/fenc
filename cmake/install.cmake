# cmake/install.cmake
# Install and CMake package-config export rules for downstream find_package(fenc).

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(_fenc_install_targets fenc_core)
set_target_properties(fenc_core PROPERTIES EXPORT_NAME core)

if(TARGET fenc_crypto_sodium)
    list(APPEND _fenc_install_targets fenc_crypto_sodium)
    set_target_properties(fenc_crypto_sodium PROPERTIES EXPORT_NAME crypto_sodium)
endif()
if(TARGET fenc_c_api)
    list(APPEND _fenc_install_targets fenc_c_api)
    set_target_properties(fenc_c_api PROPERTIES EXPORT_NAME c_api)
endif()
if(TARGET fenc_io)
    list(APPEND _fenc_install_targets fenc_io)
    set_target_properties(fenc_io PROPERTIES EXPORT_NAME io)
endif()
if(TARGET fenc_archive)
    list(APPEND _fenc_install_targets fenc_archive)
    set_target_properties(fenc_archive PROPERTIES EXPORT_NAME archive)
endif()
if(TARGET fenc_envelope)
    list(APPEND _fenc_install_targets fenc_envelope)
    set_target_properties(fenc_envelope PROPERTIES EXPORT_NAME envelope)
endif()
if(TARGET fenc_sign_openssl)
    list(APPEND _fenc_install_targets fenc_sign_openssl)
    set_target_properties(fenc_sign_openssl PROPERTIES EXPORT_NAME sign)
endif()
if(TARGET fenc_mlkem_openssl)
    list(APPEND _fenc_install_targets fenc_mlkem_openssl)
    set_target_properties(fenc_mlkem_openssl PROPERTIES EXPORT_NAME mlkem)
endif()
if(TARGET fenc_crypto_openssl)
    list(APPEND _fenc_install_targets fenc_crypto_openssl)
    set_target_properties(fenc_crypto_openssl PROPERTIES EXPORT_NAME crypto_openssl)
endif()
if(TARGET fenc_compress)
    list(APPEND _fenc_install_targets fenc_compress)
    set_target_properties(fenc_compress PROPERTIES EXPORT_NAME compress)
endif()
if(TARGET fenc_ecc)
    list(APPEND _fenc_install_targets fenc_ecc)
    set_target_properties(fenc_ecc PROPERTIES EXPORT_NAME ecc)
endif()
if(TARGET fenc_seekable)
    list(APPEND _fenc_install_targets fenc_seekable)
    set_target_properties(fenc_seekable PROPERTIES EXPORT_NAME seekable)
endif()
if(TARGET fenc_async)
    list(APPEND _fenc_install_targets fenc_async)
    set_target_properties(fenc_async PROPERTIES EXPORT_NAME async)
endif()

install(TARGETS ${_fenc_install_targets}
    EXPORT fencTargets
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
    INCLUDES DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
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
        file(GLOB _fenc_openssl_dlls "${_fenc_vcpkg_bin}/libcrypto-*.dll")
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
   AND DEFINED _fenc_sodium_lib AND NOT FENC_BUILD_SHARED_C_API)
    get_filename_component(FENC_EXPORT_SODIUM_LIB_NAME "${_fenc_sodium_lib}" NAME)
    install(FILES "${_fenc_sodium_lib}"
        DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    )
endif()

set(FENC_EXPORT_WITH_OPENSSL OFF)
if(TARGET fenc_sign_openssl)
    set(FENC_EXPORT_WITH_OPENSSL ON)
endif()

set(FENC_EXPORT_ZSTD_MODE "")
if(TARGET fenc_compress AND DEFINED _fenc_zstd_mode)
    set(FENC_EXPORT_ZSTD_MODE "${_fenc_zstd_mode}")
endif()

set(FENC_EXPORT_BUILD_SEEKABLE OFF)
if(TARGET fenc_seekable OR TARGET fenc_io OR TARGET fenc_async)
    set(FENC_EXPORT_BUILD_SEEKABLE ON)
endif()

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

if(TARGET fenc_io)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/io.hpp"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/fenc"
    )
endif()

if(TARGET fenc_archive)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/archive.hpp"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/fenc"
    )
endif()

if(TARGET fenc_envelope)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/envelope.hpp"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/fenc"
    )
endif()

if(TARGET fenc_sign_openssl)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/sign.hpp"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/fenc"
    )
endif()

if(TARGET fenc_mlkem_openssl)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/mlkem.hpp"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/fenc"
    )
endif()

if(TARGET fenc_compress)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/compress.hpp"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/fenc"
    )
endif()

if(TARGET fenc_ecc)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/ecc.hpp"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/fenc"
    )
endif()

if(TARGET fenc_seekable)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/seekable.hpp"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/fenc"
    )
endif()

if(TARGET fenc_async)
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
