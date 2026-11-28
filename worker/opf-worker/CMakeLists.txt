cmake_minimum_required(VERSION 3.16)
project(opf_worker LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(OPF_CUDA "Build with GGML CUDA backend" OFF)
option(OPF_VULKAN "Build with GGML Vulkan backend" OFF)
option(OPF_PORTABLE "Disable -march=haswell for portable builds" OFF)

if(OPF_CUDA)
    set(PF_CUDA ON CACHE BOOL "" FORCE)
endif()
if(OPF_VULKAN)
    set(PF_VULKAN ON CACHE BOOL "" FORCE)
endif()

set(PF_BUILD_TOOLS ON CACHE BOOL "" FORCE)
set(PF_BUILD_TESTS OFF CACHE BOOL "" FORCE)

set(LOCAL_PF_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/privacy-filter.cpp")
if(EXISTS "${LOCAL_PF_DIR}/CMakeLists.txt")
    add_subdirectory("${LOCAL_PF_DIR}")
    set(OPF_PF_INCLUDE_DIR "${LOCAL_PF_DIR}/include")
else()
    include(FetchContent)
    FetchContent_Declare(
        privacy_filter_cpp
        GIT_REPOSITORY https://github.com/localai-org/privacy-filter.cpp.git
        GIT_TAG 3b87bf8793f440a20fe8b2dcd00f6f27e3bfd69d
        GIT_SUBMODULES_RECURSE TRUE
    )
    FetchContent_MakeAvailable(privacy_filter_cpp)
    set(OPF_PF_INCLUDE_DIR "${privacy_filter_cpp_SOURCE_DIR}/include")
endif()

add_executable(opf-worker src/main.cpp)
target_link_libraries(opf-worker PRIVATE pf)
target_include_directories(opf-worker PRIVATE "${OPF_PF_INCLUDE_DIR}")
if(MSVC)
    target_compile_options(opf-worker PRIVATE /W4 /O2)
else()
    target_compile_options(opf-worker PRIVATE -Wall -Wextra -O3)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64" AND NOT OPF_PORTABLE)
        target_compile_options(opf-worker PRIVATE -march=haswell)
    endif()
endif()
