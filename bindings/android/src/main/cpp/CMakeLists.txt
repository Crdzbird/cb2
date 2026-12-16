# The two native libraries of the cb2 Android AAR, for one ABI:
#
#   libcb2_c.so    the C ABI of cb2 (bindings/c), built by the same
#                  CMakeLists.txt as the cb2_flutter plugin: libsodium,
#                  BLAKE3 and liboqs linked in statically, libc++ static,
#                  only the cb2_* functions of cb2_c.h exported, LOAD
#                  segments aligned to 16 KB.
#   libcb2_jni.so  the JNI glue of the Java binding
#                  (bindings/java/cb2/src/main/cpp/cb2_jni.cpp), which links
#                  libcb2_c.so and exports only JNI_OnLoad, JNI_OnUnload and
#                  the Java_com_cipherbird_cb2_Native_* functions.
#
# CB2_DEPS_ROOT names a directory with one dependency prefix per ABI, as
# bindings/flutter/cb2_flutter/tool/build_android_deps.sh writes it;
# scripts/build-aar.sh builds it under build/android-deps of this module.
cmake_minimum_required(VERSION 3.22.1)
project(cb2_android LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(CB2_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../../../.." ABSOLUTE)

add_subdirectory("${CB2_ROOT}/bindings/flutter/cb2_flutter/src" cb2_c)

add_library(cb2_jni SHARED "${CB2_ROOT}/bindings/java/cb2/src/main/cpp/cb2_jni.cpp")
target_include_directories(cb2_jni PRIVATE "${CB2_ROOT}/bindings/c/include")
target_link_libraries(cb2_jni PRIVATE cb2_c)
target_compile_options(cb2_jni PRIVATE
    -Wall -Wextra -Wpedantic -Werror -O2
    -fvisibility=hidden -fvisibility-inlines-hidden
    -ffunction-sections -fdata-sections)
target_link_options(cb2_jni PRIVATE
    "-Wl,--version-script=${CMAKE_CURRENT_LIST_DIR}/cb2_jni.map"
    "-Wl,--no-undefined" "-Wl,--gc-sections" "-Wl,--exclude-libs,ALL"
    "-Wl,-z,max-page-size=16384")
set_target_properties(cb2_jni PROPERTIES
    LINK_DEPENDS "${CMAKE_CURRENT_LIST_DIR}/cb2_jni.map")
