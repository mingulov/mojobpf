# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
cmake_minimum_required(VERSION 3.20)
project(MojoBPFCompiler LANGUAGES C CXX)

# Pin the release tool identities in the release lock, not in CMake. Never
# search another prefix when the caller supplied a specific config directory.
if(NOT DEFINED LLVM_DIR AND DEFINED ENV{LLVM_DIR})
    set(LLVM_DIR "$ENV{LLVM_DIR}")
endif()
if(DEFINED LLVM_DIR)
    if(NOT EXISTS "${LLVM_DIR}/LLVMConfig.cmake")
        message(FATAL_ERROR "LLVM_DIR='${LLVM_DIR}' has no LLVMConfig.cmake. Set LLVM_DIR to the output of the intended LLVM 22.1.x llvm-config --cmakedir.")
    endif()
    file(REAL_PATH "${LLVM_DIR}" requested_llvm_dir)
    find_package(LLVM REQUIRED CONFIG PATHS "${requested_llvm_dir}" NO_DEFAULT_PATH)
    file(REAL_PATH "${LLVM_DIR}" selected_llvm_dir)
    if(NOT selected_llvm_dir STREQUAL requested_llvm_dir)
        message(FATAL_ERROR "LLVM_DIR was not honored: ${requested_llvm_dir} != ${selected_llvm_dir}")
    endif()
else()
    find_package(LLVM 22.1 REQUIRED CONFIG)
endif()
if(NOT "${LLVM_VERSION_MAJOR}.${LLVM_VERSION_MINOR}" STREQUAL "22.1")
    message(FATAL_ERROR "LLVM_DIR='${LLVM_DIR}' selects LLVM ${LLVM_PACKAGE_VERSION}; this lowerer requires 22.1.x. Select the intended llvm-config --cmakedir.")
endif()
if(NOT "BPF" IN_LIST LLVM_TARGETS_TO_BUILD)
    message(FATAL_ERROR "LLVM ${LLVM_PACKAGE_VERSION} at ${LLVM_DIR} has no BPF target. Select a BPF-enabled build with LLVM_DIR.")
endif()
file(GENERATE OUTPUT "${CMAKE_BINARY_DIR}/mojobpf-llvm.txt"
     CONTENT "${LLVM_PACKAGE_VERSION}\n${LLVM_DIR}\n${LLVM_TOOLS_BINARY_DIR}\n$<TARGET_FILE:LLVM>\n${LLVM_INCLUDE_DIRS}\n")

add_library(mojobpf-compiler STATIC lib/TargetModel.cpp lib/Audit.cpp
    lib/HelperLowering.cpp lib/MapMetadata.cpp lib/IsaLowering.cpp
    lib/General.cpp)
target_compile_features(mojobpf-compiler PUBLIC cxx_std_17)
target_include_directories(mojobpf-compiler PUBLIC include)
target_include_directories(mojobpf-compiler SYSTEM PUBLIC ${LLVM_INCLUDE_DIRS})
separate_arguments(MOJOBPF_LLVM_DEFINITIONS NATIVE_COMMAND "${LLVM_DEFINITIONS}")
target_compile_options(mojobpf-compiler PUBLIC ${MOJOBPF_LLVM_DEFINITIONS})
target_link_libraries(mojobpf-compiler PUBLIC LLVM)
add_executable(mojobpf-lower tools/mojobpf-lower.cpp)
target_link_libraries(mojobpf-lower PRIVATE mojobpf-compiler)
# Analysis-only executable: not an emission API or an installed product tool.
add_executable(mojobpf-audit-driver tests/audit_driver.cpp)
target_link_libraries(mojobpf-audit-driver PRIVATE mojobpf-compiler)

include(CTest)
if(BUILD_TESTING)
    find_package(Python3 3.11 REQUIRED COMPONENTS Interpreter)
    execute_process(COMMAND ${Python3_EXECUTABLE} -c "import pytest"
        RESULT_VARIABLE MOJOBPF_PYTEST_IMPORT)
    if(NOT MOJOBPF_PYTEST_IMPORT EQUAL 0)
        message(FATAL_ERROR "Compiler tests require pytest for the selected Python")
    endif()
    add_test(NAME ir-roundtrip
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_ir_roundtrip.py)
    set_tests_properties(ir-roundtrip PROPERTIES
        ENVIRONMENT "MOJOBPF_LOWER=$<TARGET_FILE:mojobpf-lower>;MOJOBPF_LLVM_CONFIG=${LLVM_TOOLS_BINARY_DIR}/llvm-config")
    foreach(SUITE IN ITEMS target_model parsed_audit parsed_lowering parsed_elf general_lowering)
        add_test(NAME ${SUITE}
            COMMAND ${Python3_EXECUTABLE} -m pytest ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_${SUITE}.py -q)
        set_tests_properties(${SUITE} PROPERTIES
            ENVIRONMENT "MOJOBPF_LOWER=$<TARGET_FILE:mojobpf-lower>;MOJOBPF_AUDIT_DRIVER=$<TARGET_FILE:mojobpf-audit-driver>;MOJOBPF_LLVM_CONFIG=${LLVM_TOOLS_BINARY_DIR}/llvm-config")
    endforeach()
endif()
