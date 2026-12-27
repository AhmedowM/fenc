# cmake/async.cmake
# Optional reusable worker-pool executor and -fno-exceptions async offload layer
# (strictly outside fenc_core).

find_package(Threads REQUIRED)

add_library(fenc_async STATIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/async/async.cpp"
)
add_library(fenc::async ALIAS fenc_async)

target_link_libraries(fenc_async
    PUBLIC
        fenc::core
    PRIVATE
        Threads::Threads
)

set_target_properties(fenc_async PROPERTIES
    POSITION_INDEPENDENT_CODE "${FENC_BUILD_SHARED_C_API}"
)

fenc_apply_cxx_flags(fenc_async)
