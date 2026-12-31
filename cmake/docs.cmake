# docs.cmake -- Doxygen HTML + XML documentation targets (enabled via FENC_BUILD_DOCS=ON).
# Usage:
#   cmake -S . -B build/docs -DFENC_BUILD_DOCS=ON -DFENC_BUILD_TESTS=OFF
#   cmake --build build/docs --target doc-check

find_package(Doxygen REQUIRED OPTIONAL_COMPONENTS dot)
if(DOXYGEN_DOT_FOUND)
    set(DOXYGEN_HAVE_DOT YES)
else()
    set(DOXYGEN_HAVE_DOT NO)
endif()

set(DOXYGEN_WARNING_LOG "${CMAKE_CURRENT_BINARY_DIR}/docs/doxygen-warnings.log")

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/docs/Doxyfile.in"
    "${CMAKE_CURRENT_BINARY_DIR}/Doxyfile"
    @ONLY
)

doxygen_add_docs(doc
    CONFIG_FILE "${CMAKE_CURRENT_BINARY_DIR}/Doxyfile"
    COMMENT "Generating Doxygen HTML and XML docs for fenc"
)

if(TARGET doc)
    add_custom_target(doc_mkdir
        COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/docs/html"
        COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/docs/xml"
        COMMENT "Preparing Doxygen output directories"
        VERBATIM
    )
    add_dependencies(doc doc_mkdir)

    add_custom_target(doc-check
        COMMAND ${CMAKE_COMMAND}
            -DHTML_INDEX=${CMAKE_CURRENT_BINARY_DIR}/docs/html/index.html
            -DXML_INDEX=${CMAKE_CURRENT_BINARY_DIR}/docs/xml/index.xml
            -DWARN_LOG=${DOXYGEN_WARNING_LOG}
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/check_docs.cmake"
        DEPENDS doc
        COMMENT "Checking generated Doxygen documentation outputs"
        VERBATIM
    )
endif()
