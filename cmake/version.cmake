# cmake/version.cmake
# Resolves version from Git tag (vX.Y.Z), falling back to PROJECT_VERSION.
# Note: PROJECT_VERSION in CMakeLists.txt must be updated to match every Git release tag.

function(fenc_resolve_version out_version out_commit)
    get_filename_component(_source_dir "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/.." ABSOLUTE)
    find_package(Git QUIET)

    set(_resolved_version "")
    set(_resolved_commit "unknown")

    if(GIT_FOUND AND EXISTS "${_source_dir}/.git")
        execute_process(
            COMMAND "${GIT_EXECUTABLE}" describe --tags --abbrev=0 --match "v[0-9]*.[0-9]*.[0-9]*"
            WORKING_DIRECTORY "${_source_dir}"
            OUTPUT_VARIABLE _git_tag
            RESULT_VARIABLE _git_tag_res
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET
        )
        if(_git_tag_res EQUAL 0 AND _git_tag MATCHES "^v([0-9]+)\\.([0-9]+)\\.([0-9]+)$")
            set(_resolved_version "${CMAKE_MATCH_1}.${CMAKE_MATCH_2}.${CMAKE_MATCH_3}")
            message(STATUS "fenc: using version ${_resolved_version} from git tag (${_git_tag})")
        endif()

        execute_process(
            COMMAND "${GIT_EXECUTABLE}" rev-parse --short=8 HEAD
            WORKING_DIRECTORY "${_source_dir}"
            OUTPUT_VARIABLE _git_commit
            RESULT_VARIABLE _git_commit_res
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET
        )
        if(_git_commit_res EQUAL 0 AND NOT _git_commit STREQUAL "")
            set(_resolved_commit "${_git_commit}")
        endif()
    endif()

    if(_resolved_version STREQUAL "")
        set(_resolved_version "${PROJECT_VERSION}")
        message(STATUS "fenc: no vX.Y.Z git tag found; using PROJECT_VERSION (${_resolved_version})")
    endif()

    set(${out_version} "${_resolved_version}" PARENT_SCOPE)
    set(${out_commit} "${_resolved_commit}" PARENT_SCOPE)
endfunction()

function(fenc_configure_version_header template_file output_file version commit)
    if(NOT version MATCHES "^([0-9]+)\\.([0-9]+)\\.([0-9]+)$")
        message(FATAL_ERROR "fenc: resolved version '${version}' does not match X.Y.Z")
    endif()

    set(FENC_VERSION_MAJOR "${CMAKE_MATCH_1}")
    set(FENC_VERSION_MINOR "${CMAKE_MATCH_2}")
    set(FENC_VERSION_PATCH "${CMAKE_MATCH_3}")
    set(FENC_VERSION_COMMIT "${commit}")
    set(FENC_VERSION_STRING "${version}")
    set(FENC_VERSION_FULL_STRING "${version}-${commit}")

    get_filename_component(_output_dir "${output_file}" DIRECTORY)
    file(MAKE_DIRECTORY "${_output_dir}")
    configure_file("${template_file}" "${output_file}" @ONLY)
endfunction()
