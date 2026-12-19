# tools/check_core.cmake
# Fails if any file under CORE_DIR includes forbidden OS, filesystem, or I/O headers.

if(NOT DEFINED CORE_DIR OR NOT EXISTS "${CORE_DIR}")
    message(FATAL_ERROR "check_core: CORE_DIR is missing or does not exist: '${CORE_DIR}'")
endif()

set(_forbidden_pattern
    "#include[ \t]*[<\"](stdio\\.h|cstdio|iostream|fstream|filesystem|windows\\.h|unistd\\.h|fcntl\\.h|sys/|sodium\\.h|openssl/|zstd\\.h)"
)

file(GLOB_RECURSE _core_files
    "${CORE_DIR}/*.hpp"
    "${CORE_DIR}/*.h"
    "${CORE_DIR}/*.cpp"
    "${CORE_DIR}/*.cc"
)

set(_violations 0)
foreach(_file IN LISTS _core_files)
    file(STRINGS "${_file}" _matches REGEX "${_forbidden_pattern}")
    if(_matches)
        message(STATUS "check_core VIOLATION in ${_file}:")
        foreach(_line IN LISTS _matches)
            message(STATUS "  ${_line}")
        endforeach()
        math(EXPR _violations "${_violations} + 1")
    endif()
endforeach()

if(_violations GREATER 0)
    message(FATAL_ERROR "check_core: found forbidden includes in ${_violations} file(s)")
endif()

message(STATUS "check_core: OK (${CORE_DIR})")
