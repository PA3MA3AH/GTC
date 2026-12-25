cmake_minimum_required(VERSION 3.21)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if ("${CMAKE_SYSTEM_NAME}" STREQUAL "iOS" OR IOS)
    set(CMAKE_OSX_ARCHITECTURES "arm64")
else()
    set(CMAKE_OSX_ARCHITECTURES "arm64;x86_64")
endif()
set(CMAKE_CXX_VISIBILITY_PRESET hidden)

project(GeodeTrafficController VERSION 1.0.0)

file(GLOB_RECURSE SOURCES CONFIGURE_DEPENDS src/*.cpp)
add_library(${PROJECT_NAME} SHARED ${SOURCES})

target_compile_definitions(${PROJECT_NAME} PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
)

if (NOT DEFINED ENV{GEODE_SDK})
    message(FATAL_ERROR "Unable to find Geode SDK! Please define GEODE_SDK environment variable to point to Geode")
else()
    message(STATUS "Found Geode: $ENV{GEODE_SDK}")
endif()

add_subdirectory($ENV{GEODE_SDK} ${CMAKE_CURRENT_BINARY_DIR}/geode)

setup_geode_mod(${PROJECT_NAME} EXTERNALS geode.node-ids:1.23.3)

# MinHook is linked statically into both the mod and the optional Winsock test.
CPMAddPackage(
    NAME minhook
    GITHUB_REPOSITORY TsudaKageyu/minhook
    GIT_TAG v1.3.3
    DOWNLOAD_ONLY TRUE
)

add_library(gtc_minhook STATIC
    ${minhook_SOURCE_DIR}/src/buffer.c
    ${minhook_SOURCE_DIR}/src/hook.c
    ${minhook_SOURCE_DIR}/src/trampoline.c
)

# Точечно, только для этого файла: не даём ему подключить MSVC-интринсик
# __movsb, который наш cross-clang не резолвит при линковке.
set_source_files_properties(
    ${minhook_SOURCE_DIR}/src/trampoline.c
    PROPERTIES COMPILE_OPTIONS "-U_MSC_VER"
)

if (CMAKE_SIZEOF_VOID_P EQUAL 8)
    target_sources(gtc_minhook PRIVATE ${minhook_SOURCE_DIR}/src/hde/hde64.c)
else()
    target_sources(gtc_minhook PRIVATE ${minhook_SOURCE_DIR}/src/hde/hde32.c)
endif()

target_include_directories(gtc_minhook PUBLIC ${minhook_SOURCE_DIR}/include)
target_link_libraries(${PROJECT_NAME} ws2_32 gtc_minhook)

foreach(test tcp udp)
    if(test STREQUAL "tcp")
        set(test_src tests/winsock.cpp)
    else()
        set(test_src tests/udp_winsock.cpp src/network/wg_tunnel.cpp)
    endif()
    add_executable(gtc_${test}_test EXCLUDE_FROM_ALL ${test_src}
        src/network/hooks.cpp src/network/dns_routes.cpp src/network/udp_routes.cpp)
    target_compile_definitions(gtc_${test}_test PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
    target_link_libraries(gtc_${test}_test ws2_32 gtc_minhook)
endforeach()

# --- WireGuard core: rust/gtcwg (BoringTun + smoltcp), see scripts/build-core.sh ---
add_library(gtc_core INTERFACE)
target_include_directories(gtc_core INTERFACE
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/boringtun/include
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/gtcwg/include
)

target_link_libraries(gtc_core INTERFACE
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/gtcwg/lib/win64/gtcwg.lib
    bcrypt
    ntdll
    userenv
    advapi32
    secur32
)
target_link_libraries(${PROJECT_NAME} gtc_core)
target_link_libraries(gtc_udp_test gtc_core)
