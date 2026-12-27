# cmake/compress.cmake
# Optional single-pass streaming zstd compression layer (strictly outside fenc_core).

find_package(zstd CONFIG QUIET)
if(TARGET zstd::libzstd)
    set(_fenc_zstd_target zstd::libzstd)
    set(_fenc_zstd_mode "config")
elseif((FENC_BUILD_SHARED_C_API OR BUILD_SHARED_LIBS) AND TARGET zstd::libzstd_shared)
    # When linking into a shared library (e.g. libfenc.so), prefer the shared
    # zstd target so platforms whose system libzstd.a lacks -fPIC (e.g. Ubuntu
    # aarch64) link cleanly.
    set(_fenc_zstd_target zstd::libzstd_shared)
    set(_fenc_zstd_mode "config")
elseif(TARGET zstd::libzstd_static)
    set(_fenc_zstd_target zstd::libzstd_static)
    set(_fenc_zstd_mode "config")
elseif(TARGET zstd::libzstd_shared)
    set(_fenc_zstd_target zstd::libzstd_shared)
    set(_fenc_zstd_mode "config")
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(ZSTD REQUIRED IMPORTED_TARGET libzstd)
    set(_fenc_zstd_target PkgConfig::ZSTD)
    set(_fenc_zstd_mode "pkgconfig")
endif()

add_library(fenc_compress STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/compress/compress.cpp"
)
add_library(fenc::compress ALIAS fenc_compress)

target_link_libraries(fenc_compress
    PUBLIC
        fenc::core
    PRIVATE
        ${_fenc_zstd_target}
)

set_target_properties(fenc_compress PROPERTIES
    POSITION_INDEPENDENT_CODE "${FENC_BUILD_SHARED_C_API}"
)

fenc_apply_cxx_flags(fenc_compress)
