# check_docs.cmake -- Verify Doxygen generated HTML and XML indices cleanly.

if(NOT EXISTS "${HTML_INDEX}")
    message(FATAL_ERROR "Doxygen HTML index missing: ${HTML_INDEX}")
endif()

if(NOT EXISTS "${XML_INDEX}")
    message(FATAL_ERROR "Doxygen XML index missing: ${XML_INDEX}")
endif()

if(DEFINED WARN_LOG AND EXISTS "${WARN_LOG}")
    file(READ "${WARN_LOG}" _warn_content)
    string(STRIP "${_warn_content}" _warn_trimmed)
    if(NOT _warn_trimmed STREQUAL "")
        message(FATAL_ERROR "Doxygen reported warnings:\n${_warn_trimmed}")
    endif()
endif()

message(STATUS "Doxygen outputs verified: ${HTML_INDEX} and ${XML_INDEX}")
