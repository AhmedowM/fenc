# cmake/fuzz.cmake
# Fuzz targets for untrusted byte parsers (header, framing, stream, session, armor,
# plus optional archive, seekable, and envelope when enabled).
# With FENC_USE_LIBFUZZER=ON (Linux/Clang CI): links libFuzzer + ASan + UBSan.
# With FENC_USE_LIBFUZZER=OFF (default): links portable smoke harness for CTest.

function(_fenc_add_fuzz_target name source)
    if(FENC_USE_LIBFUZZER)
        add_executable(${name} "${source}")
        target_compile_options(${name} PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
        target_link_options(${name} PRIVATE -fsanitize=fuzzer,address,undefined)
    else()
        add_executable(${name}
            "${source}"
            "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/fuzz_main.cpp"
        )
        if(FENC_BUILD_TESTS)
            add_test(NAME ${name}_smoke COMMAND ${name})
        endif()
    endif()

    target_include_directories(${name} PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src/core"
        "${CMAKE_CURRENT_SOURCE_DIR}/fuzz"
    )
    target_link_libraries(${name} PRIVATE fenc::core ${ARGN})
    fenc_apply_cxx_flags(${name})
endfunction()

_fenc_add_fuzz_target(fuzz_header  "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/fuzz_header.cpp")
_fenc_add_fuzz_target(fuzz_framing "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/fuzz_framing.cpp")
_fenc_add_fuzz_target(fuzz_stream  "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/fuzz_stream.cpp")
_fenc_add_fuzz_target(fuzz_session "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/fuzz_session.cpp")
_fenc_add_fuzz_target(fuzz_armor   "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/fuzz_armor.cpp")

if(TARGET fenc_ext AND FENC_BUILD_ARCHIVE)
    _fenc_add_fuzz_target(fuzz_archive "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/fuzz_archive.cpp" fenc::ext)
endif()
if(TARGET fenc_ext AND FENC_BUILD_SEEKABLE)
    _fenc_add_fuzz_target(fuzz_seekable "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/fuzz_seekable.cpp" fenc::ext)
endif()
if(TARGET fenc_ext AND FENC_BUILD_ENVELOPE)
    _fenc_add_fuzz_target(fuzz_envelope "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/fuzz_envelope.cpp" fenc::ext)
endif()
