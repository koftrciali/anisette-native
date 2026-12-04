cmake_minimum_required(VERSION 3.16)
project(adi_macos LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug)
endif()
add_compile_options(-Wall -Wextra -g)

# nlohmann/json vendor edildi (include/nlohmann/json.hpp) — ağ/FetchContent gerekmez.

# Çekirdek kütüphane: main.cpp hariç tüm src/*.cpp.
file(GLOB_RECURSE ADI_CORE_SOURCES CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/src/*.cpp")
list(FILTER ADI_CORE_SOURCES EXCLUDE REGEX "/(main|server)\\.cpp$")

add_library(adi_core STATIC ${ADI_CORE_SOURCES})
target_include_directories(adi_core PUBLIC "${CMAKE_SOURCE_DIR}/include")

add_executable(adi-otp "${CMAKE_SOURCE_DIR}/src/main.cpp")
target_link_libraries(adi-otp PRIVATE adi_core)

add_executable(adi-serve "${CMAKE_SOURCE_DIR}/src/server.cpp")
target_link_libraries(adi-serve PRIVATE adi_core)

# Testler (tests/*.cpp -> her biri ayrı exe, basit assert tabanlı).
enable_testing()
file(GLOB ADI_TESTS CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/tests/*.cpp")
foreach(test_src ${ADI_TESTS})
  get_filename_component(test_name "${test_src}" NAME_WE)
  add_executable(${test_name} "${test_src}")
  target_link_libraries(${test_name} PRIVATE adi_core)
  add_test(NAME ${test_name} COMMAND ${test_name})
endforeach()
