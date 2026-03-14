cmake_minimum_required(VERSION 3.16)

project(vault LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(PkgConfig REQUIRED)
pkg_check_modules(OPENSSL REQUIRED IMPORTED_TARGET openssl)
pkg_check_modules(SQLITE3 REQUIRED IMPORTED_TARGET sqlite3)
find_path(ARGON2_INCLUDE_DIR
    NAMES argon2.h
    HINTS
        /opt/homebrew/opt/argon2/include
        /usr/local/opt/argon2/include
)
find_library(ARGON2_LIBRARY
    NAMES argon2 libargon2
    HINTS
        /opt/homebrew/opt/argon2/lib
        /usr/local/opt/argon2/lib
)

if(NOT ARGON2_INCLUDE_DIR OR NOT ARGON2_LIBRARY)
    message(FATAL_ERROR "Argon2 library not found. Install argon2 and ensure headers and libraries are available.")
endif()

add_executable(vault
    src/crypto.cpp
    src/main.cpp
    src/terminal.cpp
    src/vault.cpp
)

target_include_directories(vault PRIVATE src ${ARGON2_INCLUDE_DIR})
target_link_libraries(vault PRIVATE PkgConfig::OPENSSL PkgConfig::SQLITE3 ${ARGON2_LIBRARY})

enable_testing()
add_test(NAME vault_smoke COMMAND sh ${CMAKE_SOURCE_DIR}/tests/smoke.sh ${CMAKE_BINARY_DIR})
add_test(NAME vault_wrapper_symlink COMMAND sh ${CMAKE_SOURCE_DIR}/tests/wrapper_symlink.sh ${CMAKE_BINARY_DIR} ${CMAKE_SOURCE_DIR})
