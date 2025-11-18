cmake_minimum_required(VERSION 3.16)
project(bitcoin_block_proposal LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# VCPKG dependencies
find_package(cpr CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)

# === Efficient SHA-256 from consolidated_sha.txt (reusing its CMake shape) ===
add_library(sha256_mini
    external/sha256mini/src/sha256_portable.cpp
    external/sha256mini/src/sha256_dispatch.cpp
    external/sha256mini/src/cpufeatures.cpp
    external/sha256mini/src/sha256_avx2.cpp
)
target_include_directories(sha256_mini PUBLIC external/sha256mini/include)

# === Main executable ===
add_executable(blk_proposal
    src/main.cpp
    src/block_assembly.cpp
)
target_link_libraries(blk_proposal PRIVATE sha256_mini cpr::cpr nlohmann_json::nlohmann_json)


# ---- libbitcoinkernel (imported static) ----
# Set these when configuring CMake, e.g.:
#   -DBITCOIN_KERNEL_LIB=/path/to/libbitcoinkernel.a
#   -DBITCOIN_KERNEL_INCLUDE_DIR=/path/to/bitcoin/src
set(BITCOIN_KERNEL_LIB "" CACHE FILEPATH "Path to libbitcoinkernel.a")
set(BITCOIN_KERNEL_INCLUDE_DIR "" CACHE PATH "Path to dir containing kernel/bitcoinkernel.h")

if (NOT BITCOIN_KERNEL_LIB OR NOT EXISTS "${BITCOIN_KERNEL_LIB}")
  message(FATAL_ERROR "Set -DBITCOIN_KERNEL_LIB to your libbitcoinkernel.a")
endif()
if (NOT BITCOIN_KERNEL_INCLUDE_DIR OR NOT EXISTS "${BITCOIN_KERNEL_INCLUDE_DIR}")
  message(FATAL_ERROR "Set -DBITCOIN_KERNEL_INCLUDE_DIR to the directory that contains kernel/bitcoinkernel.h")
endif()

add_library(bitcoinkernel STATIC IMPORTED GLOBAL)
set_target_properties(bitcoinkernel PROPERTIES
    IMPORTED_LOCATION "${BITCOIN_KERNEL_LIB}"
    INTERFACE_INCLUDE_DIRECTORIES "${BITCOIN_KERNEL_INCLUDE_DIR}"
)

# Threads are often needed by the kernel; safe to link them.
find_package(Threads REQUIRED)

target_link_libraries(blk_proposal PRIVATE bitcoinkernel Threads::Threads)
