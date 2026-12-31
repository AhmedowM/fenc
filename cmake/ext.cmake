# cmake/ext.cmake
# Consolidated optional extension library (fenc_ext / fenc::ext).
# Compiles only the enabled extension modules outside src/core/:
#   FENC_BUILD_FS, FENC_BUILD_ARCHIVE, FENC_BUILD_ENVELOPE,
#   FENC_BUILD_ECC, FENC_BUILD_SEEKABLE, FENC_BUILD_ASYNC.

set(_fenc_ext_sources "")
set(_fenc_ext_needs_threads OFF)

if(FENC_BUILD_FS)
    if(NOT FENC_WITH_SODIUM)
        message(FATAL_ERROR "FENC_BUILD_FS=ON requires FENC_WITH_SODIUM=ON")
    endif()
    if(WIN32)
        list(APPEND _fenc_ext_sources "${CMAKE_CURRENT_SOURCE_DIR}/src/io/platform_win32.cpp")
    else()
        list(APPEND _fenc_ext_sources "${CMAKE_CURRENT_SOURCE_DIR}/src/io/platform_posix.cpp")
    endif()
    list(APPEND _fenc_ext_sources "${CMAKE_CURRENT_SOURCE_DIR}/src/io/pipeline.cpp")
    set(_fenc_ext_needs_threads ON)
endif()

if(FENC_BUILD_ARCHIVE)
    list(APPEND _fenc_ext_sources
        "${CMAKE_CURRENT_SOURCE_DIR}/src/archive/archive.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/archive/indexed_archive.cpp"
    )
endif()

if(FENC_BUILD_ENVELOPE)
    list(APPEND _fenc_ext_sources "${CMAKE_CURRENT_SOURCE_DIR}/src/envelope/envelope.cpp")
endif()

if(FENC_BUILD_ECC)
    list(APPEND _fenc_ext_sources "${CMAKE_CURRENT_SOURCE_DIR}/src/ecc/ecc.cpp")
endif()

if(FENC_BUILD_SEEKABLE)
    list(APPEND _fenc_ext_sources "${CMAKE_CURRENT_SOURCE_DIR}/src/seekable/seekable.cpp")
    set(_fenc_ext_needs_threads ON)
endif()

if(FENC_BUILD_ASYNC)
    list(APPEND _fenc_ext_sources "${CMAKE_CURRENT_SOURCE_DIR}/src/async/async.cpp")
    set(_fenc_ext_needs_threads ON)
endif()

if(_fenc_ext_sources)
    add_library(fenc_ext STATIC ${_fenc_ext_sources})
    add_library(fenc::ext ALIAS fenc_ext)

    target_link_libraries(fenc_ext
        PUBLIC
            fenc::core
    )

    if(_fenc_ext_needs_threads)
        find_package(Threads REQUIRED)
        target_link_libraries(fenc_ext PRIVATE Threads::Threads)
    endif()

    set_target_properties(fenc_ext PROPERTIES
        POSITION_INDEPENDENT_CODE "${FENC_BUILD_SHARED_C_API}"
    )

    fenc_apply_cxx_flags(fenc_ext)
endif()
