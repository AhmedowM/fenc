# cmake/core.cmake
# Pure C++23 encryption core library (zero OS, filesystem, or I/O dependencies).

add_library(fenc_core STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/core/error.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/core/header.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/core/framing.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/core/stream.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/core/session.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/core/buffer.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/core/kdf.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/core/packet.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/core/ratchet.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/core/armor.cpp"
)
add_library(fenc::core ALIAS fenc_core)

include(GNUInstallDirs)

target_include_directories(fenc_core
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/generated>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

fenc_apply_cxx_flags(fenc_core)

set_target_properties(fenc_core PROPERTIES
    EXPORT_COMPILE_COMMANDS ON
    POSITION_INDEPENDENT_CODE "${FENC_BUILD_SHARED_C_API}"
)
