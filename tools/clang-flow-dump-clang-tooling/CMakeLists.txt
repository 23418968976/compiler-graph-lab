cmake_minimum_required(VERSION 3.20)
project(clang_flow_dump_clang_tooling LANGUAGES C CXX)

find_package(LLVM REQUIRED CONFIG)
find_package(Clang REQUIRED CONFIG)

if(DEFINED Clang_VERSION_MAJOR AND Clang_VERSION_MAJOR GREATER 0
   AND NOT Clang_VERSION_MAJOR EQUAL LLVM_VERSION_MAJOR)
  message(FATAL_ERROR "Clang ${Clang_VERSION_MAJOR} and LLVM ${LLVM_VERSION_MAJOR} must have the same major version")
endif()

set(CLANG_FLOW_EXPECTED_LLVM_MAJOR "" CACHE STRING "Required LLVM/Clang major version")
if(CLANG_FLOW_EXPECTED_LLVM_MAJOR AND NOT LLVM_VERSION_MAJOR EQUAL CLANG_FLOW_EXPECTED_LLVM_MAJOR)
  message(FATAL_ERROR
    "Expected LLVM/Clang ${CLANG_FLOW_EXPECTED_LLVM_MAJOR}, but LLVMConfig reports ${LLVM_PACKAGE_VERSION}"
  )
endif()

message(STATUS "clang-flow-dump LLVM ${LLVM_PACKAGE_VERSION} from ${LLVM_DIR}")
message(STATUS "clang-flow-dump Clang config from ${Clang_DIR}")

add_executable(clang-flow-dump-clang-tooling src/main.cpp)
set_target_properties(
  clang-flow-dump-clang-tooling
  PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/.."
)
target_compile_features(clang-flow-dump-clang-tooling PRIVATE cxx_std_17)
target_include_directories(clang-flow-dump-clang-tooling PRIVATE ${LLVM_INCLUDE_DIRS} ${CLANG_INCLUDE_DIRS})
separate_arguments(LLVM_DEFINITIONS_LIST NATIVE_COMMAND "${LLVM_DEFINITIONS}")
target_compile_options(clang-flow-dump-clang-tooling PRIVATE ${LLVM_DEFINITIONS_LIST})
if(NOT LLVM_ENABLE_RTTI)
  target_compile_options(clang-flow-dump-clang-tooling PRIVATE -fno-rtti)
endif()
target_link_directories(clang-flow-dump-clang-tooling PRIVATE ${LLVM_LIBRARY_DIRS})
target_link_libraries(clang-flow-dump-clang-tooling PRIVATE clang-cpp LLVM)
