cmake_minimum_required(VERSION 3.25)
project(fenc_android_jni LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(fenc CONFIG REQUIRED)

add_library(fenc_jni SHARED fenc_jni.c)
target_link_libraries(fenc_jni PRIVATE fenc::c_api)
