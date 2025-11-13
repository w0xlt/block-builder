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
