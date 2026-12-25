# cmake/install.cmake
# Install and CMake package-config export rules for downstream find_package(fenc).

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(_fenc_install_targets fenc_core)
if(TARGET fenc_crypto_sodium)
    list(APPEND _fenc_install_targets fenc_crypto_sodium)
endif()
if(TARGET fenc_c_api)
    list(APPEND _fenc_install_targets fenc_c_api)
endif()
if(TARGET fenc_io)
    list(APPEND _fenc_install_targets fenc_io)
endif()
if(TARGET fenc_archive)
    list(APPEND _fenc_install_targets fenc_archive)
endif()
if(TARGET fenc_envelope)
    list(APPEND _fenc_install_targets fenc_envelope)
endif()
if(TARGET fenc_sign_openssl)
    list(APPEND _fenc_install_targets fenc_sign_openssl)
endif()
if(TARGET fenc_compress)
    list(APPEND _fenc_install_targets fenc_compress)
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

if(WIN32 AND FENC_WITH_SODIUM)
    set(_fenc_sodium_dll "")
    if(DEFINED _VCPKG_INSTALLED_DIR AND DEFINED VCPKG_TARGET_TRIPLET
       AND EXISTS "${_VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin/libsodium.dll")
        set(_fenc_sodium_dll "${_VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin/libsodium.dll")
    elseif(DEFINED VCPKG_SODIUM_LIBRARY_RELEASE)
        get_filename_component(_fenc_sodium_lib_dir "${VCPKG_SODIUM_LIBRARY_RELEASE}" DIRECTORY)
        if(EXISTS "${_fenc_sodium_lib_dir}/../bin/libsodium.dll")
            set(_fenc_sodium_dll "${_fenc_sodium_lib_dir}/../bin/libsodium.dll")
        endif()
    endif()
    if(_fenc_sodium_dll)
        install(FILES "${_fenc_sodium_dll}"
            DESTINATION "${CMAKE_INSTALL_BINDIR}"
            CONFIGURATIONS Release RelWithDebInfo MinSizeRel
        )
    endif()
endif()

if(DEFINED FENC_SODIUM_ROOT AND NOT FENC_SODIUM_ROOT STREQUAL ""
   AND DEFINED _fenc_sodium_lib AND NOT FENC_BUILD_SHARED_C_API)
    install(FILES "${_fenc_sodium_lib}"
        DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    )
endif()

install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc"
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
    FILES_MATCHING
    PATTERN "*.hpp"
    PATTERN "*.h"
    PATTERN "io.hpp" EXCLUDE
    PATTERN "archive.hpp" EXCLUDE
    PATTERN "envelope.hpp" EXCLUDE
    PATTERN "sign.hpp" EXCLUDE
    PATTERN "compress.hpp" EXCLUDE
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

if(TARGET fenc_compress)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/compress.hpp"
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
