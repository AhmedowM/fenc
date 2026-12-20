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

install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc"
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
    FILES_MATCHING
    PATTERN "*.hpp"
    PATTERN "*.h"
)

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
