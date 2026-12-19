# cmake/warnings.cmake
# Strict C++23 subset flags (-fno-exceptions -fno-rtti) and warnings-as-errors.

function(fenc_apply_cxx_flags target)
    target_compile_features(${target} PUBLIC cxx_std_23)
    set_target_properties(${target} PROPERTIES
        CXX_STANDARD 23
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )

    if(MSVC)
        # Strip CMake's default /EHsc so /EHs-c- emits no D9025 override warning.
        foreach(_flag_var CMAKE_CXX_FLAGS CMAKE_CXX_FLAGS_DEBUG CMAKE_CXX_FLAGS_RELEASE
                          CMAKE_CXX_FLAGS_RELWITHDEBINFO CMAKE_CXX_FLAGS_MINSIZEREL)
            if(DEFINED ${_flag_var})
                string(REPLACE "/EHsc" "" _cleaned "${${_flag_var}}")
                set(${_flag_var} "${_cleaned}" PARENT_SCOPE)
            endif()
        endforeach()
        target_compile_options(${target} PRIVATE
            /W4 /WX
            /permissive-
            /EHs-c-
            /GR-
            /Zc:__cplusplus
        )
        target_compile_definitions(${target} PRIVATE _HAS_EXCEPTIONS=0)
    else()
        target_compile_options(${target} PRIVATE
            -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion
            -Wshadow -Wnon-virtual-dtor -Wold-style-cast -Wcast-align
            -Wnull-dereference -Wdouble-promotion -Werror
            -fno-exceptions
            -fno-rtti
        )
    endif()
endfunction()
