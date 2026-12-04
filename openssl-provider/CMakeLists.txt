# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
cmake_minimum_required(VERSION 3.20)
project(kaiburr_provider VERSION 1.0.0 LANGUAGES C ASM)

# Unoptimized builds are about eight times slower and need much larger stacks,
# so never fall back to them silently.
get_property(KAIBURR_MULTI_CONFIG GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if(NOT KAIBURR_MULTI_CONFIG AND NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
  set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS
    Release RelWithDebInfo MinSizeRel Debug)
endif()

include(CTest)
include(GNUInstallDirs)

option(KAIBURR_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(KAIBURR_BUILD_TESTS "Build the test suite" ${BUILD_TESTING})
option(KAIBURR_BUILD_EXAMPLES "Build example and benchmark programs" ON)
option(KAIBURR_ENABLE_FUZZERS "Build the optional libFuzzer target (Clang only)" OFF)
option(KAIBURR_ENABLE_TIMING_TESTS "Enable statistical timing tests in CTest" OFF)
option(KAIBURR_ENABLE_HARDENING "Enable release hardening flags" ON)
option(KAIBURR_ENABLE_REPRODUCIBLE "Enable reproducible build flags" ON)
option(KAIBURR_GENERATE_SBOM "Generate a CycloneDX SBOM during the build" OFF)

include(CheckCCompilerFlag)
include(CheckCSourceCompiles)

set(KAIBURR_GNU_LIKE OFF)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  set(KAIBURR_GNU_LIKE ON)
endif()
set(KAIBURR_X86_64 OFF)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
  set(KAIBURR_X86_64 ON)
endif()

# The assembly uses the 64-bit System V calling convention and ELF or Mach-O.
if(KAIBURR_GNU_LIKE AND UNIX AND NOT WIN32 AND CMAKE_SIZEOF_VOID_P EQUAL 8)
  check_c_source_compiles("
    #if !defined(__x86_64__) || defined(_WIN32) || (!defined(__ELF__) && !defined(__APPLE__))
    #error Unsupported assembly ABI
    #endif
    int main(void) { return 0; }" KAIBURR_HAVE_AVX2_ABI)
endif()
option(KAIBURR_ENABLE_AVX2 "Enable the AVX2 implementation with runtime detection"
  ${KAIBURR_HAVE_AVX2_ABI})
if(KAIBURR_ENABLE_AVX2 AND NOT KAIBURR_HAVE_AVX2_ABI)
  message(FATAL_ERROR "Kaiburr AVX2 requires the x86-64 System V ABI with ELF or Mach-O. Use the scalar backend on this target.")
endif()

# ---------------------------------------------------------------------------
# Compiler options

set(KAIBURR_RELEASE_OPTIONS "")
if(KAIBURR_GNU_LIKE AND KAIBURR_ENABLE_HARDENING)
  check_c_compiler_flag(-fstack-protector-strong KAIBURR_HAVE_STACK_PROTECTOR)
  if(KAIBURR_HAVE_STACK_PROTECTOR)
    list(APPEND KAIBURR_RELEASE_OPTIONS -fstack-protector-strong)
  endif()
  check_c_compiler_flag(-fstack-clash-protection KAIBURR_HAVE_STACK_CLASH)
  if(KAIBURR_HAVE_STACK_CLASH)
    list(APPEND KAIBURR_RELEASE_OPTIONS -fstack-clash-protection)
  endif()
  if(KAIBURR_X86_64)
    check_c_compiler_flag(-fcf-protection=full KAIBURR_HAVE_CET)
    if(KAIBURR_HAVE_CET)
      list(APPEND KAIBURR_RELEASE_OPTIONS -fcf-protection=full)
    endif()
  endif()
  # Read the compiler's effective optimization setting, including custom configs.
  list(APPEND KAIBURR_RELEASE_OPTIONS
    $<$<AND:$<COMPILE_LANGUAGE:C>,$<NOT:$<CONFIG:Debug>>>:-include${CMAKE_CURRENT_SOURCE_DIR}/src/fortify.h>)
endif()
if(KAIBURR_GNU_LIKE AND KAIBURR_ENABLE_REPRODUCIBLE)
  foreach(kind IN ITEMS file debug macro)
    string(TOUPPER ${kind} upper)
    check_c_compiler_flag("-f${kind}-prefix-map=${CMAKE_CURRENT_SOURCE_DIR}=."
      KAIBURR_HAVE_${upper}_MAP)
    if(KAIBURR_HAVE_${upper}_MAP)
      list(APPEND KAIBURR_RELEASE_OPTIONS
        "-f${kind}-prefix-map=${CMAKE_CURRENT_SOURCE_DIR}=.")
    endif()
  endforeach()
endif()

# Settings for everything that ends up in a provider module.
function(kaiburr_configure_target target)
  set_target_properties(${target} PROPERTIES
    C_STANDARD 99 C_STANDARD_REQUIRED YES C_EXTENSIONS YES
    POSITION_INDEPENDENT_CODE YES C_VISIBILITY_PRESET hidden)
  if(KAIBURR_GNU_LIKE)
    target_compile_options(${target} PRIVATE ${KAIBURR_RELEASE_OPTIONS}
      -Wall -Wextra -Wpedantic -Wshadow -Wpointer-arith -Wstrict-prototypes)
    if(KAIBURR_WARNINGS_AS_ERRORS)
      target_compile_options(${target} PRIVATE -Werror)
    endif()
  endif()
endfunction()

find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)
if(NOT DEFINED OPENSSL_VERSION AND DEFINED OpenSSL_VERSION)
  set(OPENSSL_VERSION "${OpenSSL_VERSION}")
endif()
if(KAIBURR_BUILD_TESTS)
  find_package(OpenSSL 3.5 REQUIRED COMPONENTS SSL)
  find_package(Threads REQUIRED)
endif()

# ---------------------------------------------------------------------------
# Arithmetic backends

set(KAIBURR_DIMENSIONS 1792 4608 6144)
set(KAIBURR_AVX2_FLAGS -mavx2 -mbmi2 -mpopcnt)

# Compiled once per backend and parameter set.
set(KAIBURR_COMMON_SOURCES
  src/common/indcpa.c
  src/common/kem.c
  src/common/noise.c
  src/common/polyvec.c
  src/common/symmetric-shake.c
  src/common/verify.c)
set(KAIBURR_REF_SOURCES
  src/ref/matrix.c
  src/ref/noise_vec.c
  src/ref/ntt.c
  src/ref/poly.c
  src/ref/reduce.c)
set(KAIBURR_AVX2_SOURCES
  src/avx2/consts.c
  src/avx2/matrix.c
  src/avx2/noise_vec.c
  src/avx2/poly.c
  src/avx2/rejsample.c
  src/avx2/basemul.S
  src/avx2/fq.S
  src/avx2/invntt.S
  src/avx2/ntt.S
  src/avx2/shuffle.S)
# Compiled once per backend.
set(KAIBURR_REF_KECCAK_SOURCES src/common/fips202.c)
set(KAIBURR_AVX2_KECCAK_SOURCES
  src/common/fips202.c
  src/avx2/fips202x4.c
  src/avx2/keccak4x/KeccakP-1600-times4-SIMD256.c)

# Unoptimized AVX2 intrinsics spill heavily. Bound the four-way Keccak frame
# and the nested matrix/rejection path even in custom diagnostic builds.
if(KAIBURR_ENABLE_AVX2)
  set_source_files_properties(
    src/avx2/keccak4x/KeccakP-1600-times4-SIMD256.c src/avx2/rejsample.c
    PROPERTIES COMPILE_OPTIONS "$<$<NOT:$<CONFIG:Release,RelWithDebInfo,MinSizeRel>>:-O1>")
endif()
# GCC emits per-object call graphs for ordinary builds and defers them to the
# linker for LTO. Sanitizer instrumentation has its own stack requirements.
set(stack_graph_configs "")
if(CMAKE_C_COMPILER_ID STREQUAL "GNU" AND BUILD_TESTING AND KAIBURR_BUILD_TESTS
   AND NOT CMAKE_C_FLAGS MATCHES "-fsanitize|-flto")
  check_c_compiler_flag("-fcallgraph-info=su" KAIBURR_HAVE_STACK_GRAPH)
  if(KAIBURR_HAVE_STACK_GRAPH)
    foreach(config IN LISTS CMAKE_BUILD_TYPE CMAKE_CONFIGURATION_TYPES)
      string(TOUPPER "${config}" config_upper)
      if(NOT CMAKE_C_FLAGS_${config_upper} MATCHES "-fsanitize|-flto"
         AND NOT CMAKE_INTERPROCEDURAL_OPTIMIZATION
         AND NOT CMAKE_INTERPROCEDURAL_OPTIMIZATION_${config_upper})
        list(APPEND stack_graph_configs "${config}")
      endif()
    endforeach()
    list(JOIN stack_graph_configs "," stack_graph_condition)
  endif()
endif()

# kaiburr_add_backend(<target prefix> <ref|avx2> [compile definitions...])
# creates the object libraries and sets <target prefix>_OBJECTS in the caller.
function(kaiburr_add_backend prefix backend)
  string(TOUPPER ${backend} upper)
  set(flags "")
  if(backend STREQUAL "avx2")
    set(flags ${KAIBURR_AVX2_FLAGS})
  endif()
  set(objects "")

  add_library(${prefix}_keccak OBJECT ${KAIBURR_${upper}_KECCAK_SOURCES})
  target_include_directories(${prefix}_keccak PRIVATE src/${backend})
  set(targets ${prefix}_keccak)
  foreach(dimension IN LISTS KAIBURR_DIMENSIONS)
    add_library(${prefix}_${dimension} OBJECT
      ${KAIBURR_COMMON_SOURCES} ${KAIBURR_${upper}_SOURCES})
    target_compile_definitions(${prefix}_${dimension} PRIVATE
      KAIBURR_DIMENSION=${dimension} KAIBURR_BACKEND=${backend} ${ARGN})
    target_include_directories(${prefix}_${dimension} PRIVATE
      src/${backend} src/common)
    list(APPEND targets ${prefix}_${dimension})
  endforeach()
  foreach(target IN LISTS targets)
    kaiburr_configure_target(${target})
    target_compile_options(${target} PRIVATE ${flags})
    if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
      target_compile_options(${target} PRIVATE $<$<COMPILE_LANGUAGE:C>:-Werror=frame-larger-than=8192>)
    elseif(CMAKE_C_COMPILER_ID MATCHES "Clang")
      target_compile_options(${target} PRIVATE
        $<$<COMPILE_LANGUAGE:C>:-Wframe-larger-than=8192;-Werror=frame-larger-than>)
    endif()
    if(stack_graph_configs AND prefix STREQUAL "kaiburr_${backend}")
      target_compile_options(${target} PRIVATE
        $<$<AND:$<COMPILE_LANGUAGE:C>,$<CONFIG:${stack_graph_condition}>>:-fcallgraph-info=su>)
    endif()
    list(APPEND objects $<TARGET_OBJECTS:${target}>)
  endforeach()
  set(${prefix}_OBJECTS ${objects} PARENT_SCOPE)
endfunction()

kaiburr_add_backend(kaiburr_ref ref)
set(KAIBURR_BACKEND_OBJECTS ${kaiburr_ref_OBJECTS})
set(KAIBURR_BACKEND_DEFINITIONS "")
add_library(kaiburr_ref STATIC ${kaiburr_ref_OBJECTS})
target_include_directories(kaiburr_ref PUBLIC src)

if(KAIBURR_ENABLE_AVX2)
  kaiburr_add_backend(kaiburr_avx2 avx2)
  # The runtime ISA probe must never inherit AVX2/BMI2/POPCNT codegen flags.
  add_library(kaiburr_cpu OBJECT src/cpu.c)
  kaiburr_configure_target(kaiburr_cpu)
  list(APPEND kaiburr_avx2_OBJECTS $<TARGET_OBJECTS:kaiburr_cpu>)

  list(APPEND KAIBURR_BACKEND_OBJECTS ${kaiburr_avx2_OBJECTS})
  set(KAIBURR_BACKEND_DEFINITIONS KAIBURR_ENABLE_AVX2)
  add_library(kaiburr_avx2 STATIC ${kaiburr_avx2_OBJECTS})
  target_include_directories(kaiburr_avx2 PUBLIC src)
  target_compile_definitions(kaiburr_avx2 PUBLIC KAIBURR_ENABLE_AVX2)
endif()

# ---------------------------------------------------------------------------
# Provider modules

set(KAIBURR_PROVIDER_SOURCES
  src/provider.c
  src/keymgmt.c
  src/kem.c
  src/hybrid_keymgmt.c
  src/hybrid_kem.c
  src/selftest.c)

function(kaiburr_add_module name)
  add_library(${name} MODULE
    ${KAIBURR_PROVIDER_SOURCES} ${ARGN} ${KAIBURR_BACKEND_OBJECTS})
  set_target_properties(${name} PROPERTIES PREFIX "" OUTPUT_NAME ${name})
  kaiburr_configure_target(${name})
  target_include_directories(${name} PRIVATE src)
  target_compile_definitions(${name} PRIVATE ${KAIBURR_BACKEND_DEFINITIONS})
  target_link_libraries(${name} PRIVATE OpenSSL::Crypto)
  if(UNIX AND NOT APPLE)
    target_link_options(${name} PRIVATE
      -Wl,--no-undefined -Wl,-z,noexecstack
      -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/kaiburr.map
      -Wl,-z,relro,-z,now)
  endif()
endfunction()

kaiburr_add_module(kaiburr)
if(KAIBURR_BUILD_TESTS)
  # Failure hooks exist only in this module, which is never installed.
  kaiburr_add_module(kaiburr_test src/test_hooks.c)
  target_compile_definitions(kaiburr_test PRIVATE
    KAIBURR_TEST_HOOKS KAIBURR_TEST_FORCE_SCALAR)
  target_compile_options(kaiburr_test PRIVATE
    $<$<COMPILE_LANGUAGE:C>:-include${CMAKE_CURRENT_SOURCE_DIR}/src/test_hooks.h>)
endif()

# ---------------------------------------------------------------------------
# Tests

if(KAIBURR_BUILD_TESTS)
  # kaiburr_add_test(<CTest name> <executable> SOURCES... [LIBS ...] [ARGS ...]
  #                  [DEFS ...])
  function(kaiburr_add_test name executable)
    cmake_parse_arguments(T "" "" "SOURCES;LIBS;ARGS;DEFS" ${ARGN})
    add_executable(${executable} ${T_SOURCES})
    target_include_directories(${executable} PRIVATE src tests)
    target_compile_definitions(${executable} PRIVATE ${T_DEFS})
    target_link_libraries(${executable} PRIVATE ${T_LIBS} OpenSSL::Crypto)
    add_test(NAME ${name} COMMAND ${executable} ${T_ARGS})
    set_tests_properties(${name} PROPERTIES SKIP_RETURN_CODE 77)
  endfunction()
  set(MODULE $<TARGET_FILE:kaiburr>)
  set(TEST_MODULE $<TARGET_FILE:kaiburr_test>)

  # Arithmetic unit tests use each backend's internal headers.
  function(kaiburr_add_arith_test backend)
    foreach(dimension IN LISTS KAIBURR_DIMENSIONS)
      set(name kaiburr_arith_${backend}_${dimension})
      kaiburr_add_test(arith-${backend}-${dimension} ${name}
        SOURCES tests/arith_test.c LIBS kaiburr_${backend}
        DEFS KAIBURR_DIMENSION=${dimension} KAIBURR_BACKEND=${backend})
      target_include_directories(${name} PRIVATE src/${backend} src/common)
      if(backend STREQUAL "avx2")
        target_compile_options(${name} PRIVATE ${KAIBURR_AVX2_FLAGS})
        target_compile_definitions(${name} PRIVATE KAIBURR_TEST_AVX2)
      endif()
    endforeach()
  endfunction()

  kaiburr_add_arith_test(ref)
  kaiburr_add_test(ref-kat kaiburr_ref_kat SOURCES tests/ref_kat.c LIBS kaiburr_ref)
  if(KAIBURR_ENABLE_AVX2)
    kaiburr_add_arith_test(avx2)
    kaiburr_add_test(avx2-kat kaiburr_avx2_kat
      SOURCES tests/ref_kat.c LIBS kaiburr_avx2 DEFS KAIBURR_TEST_AVX2)
    kaiburr_add_test(avx2-diff kaiburr_avx2_diff
      SOURCES tests/avx2_diff.c LIBS kaiburr_ref kaiburr_avx2)
  endif()

  kaiburr_add_test(provider kaiburr_provider_test
    SOURCES tests/provider_test.c LIBS kaiburr_ref ARGS ${MODULE})
  kaiburr_add_test(hybrid kaiburr_hybrid_test
    SOURCES tests/hybrid_test.c LIBS kaiburr_ref ARGS ${MODULE})
  kaiburr_add_test(behavior kaiburr_behavior_test
    SOURCES tests/behavior_test.c ARGS ${MODULE})
  add_test(NAME secure-export COMMAND kaiburr_behavior_test ${MODULE} --secure-heap)
  set_tests_properties(secure-export PROPERTIES SKIP_RETURN_CODE 77)
  kaiburr_add_test(component-policy kaiburr_component_policy_test
    SOURCES tests/component_policy_test.c LIBS OpenSSL::SSL ARGS ${MODULE})
  kaiburr_add_test(child-context kaiburr_child_context_test
    SOURCES tests/child_context_test.c LIBS Threads::Threads ARGS ${MODULE})
  kaiburr_add_test(behavior-scalar kaiburr_behavior_scalar_test
    SOURCES tests/behavior_test.c ARGS ${TEST_MODULE})
  kaiburr_add_test(dispatch kaiburr_dispatch_test
    SOURCES tests/dispatch_test.c ARGS ${MODULE} ${TEST_MODULE})
  kaiburr_add_test(lifetime kaiburr_lifetime_test
    SOURCES tests/lifetime_test.c ARGS ${MODULE})
  kaiburr_add_test(selftest kaiburr_selftest_test
    SOURCES tests/selftest_test.c LIBS OpenSSL::SSL Threads::Threads ARGS ${MODULE})
  kaiburr_add_test(provider-contract kaiburr_contract_test
    SOURCES tests/contract_test.c ARGS ${MODULE})
  kaiburr_add_test(failure-injection kaiburr_failure_test
    SOURCES tests/failure_test.c ARGS ${TEST_MODULE})
  kaiburr_add_test(oom kaiburr_oom_test
    SOURCES tests/oom_test.c ARGS ${TEST_MODULE})
  kaiburr_add_test(concurrency kaiburr_concurrency_test
    SOURCES tests/concurrency_test.c LIBS OpenSSL::SSL Threads::Threads ARGS ${MODULE})
  kaiburr_add_test(tls kaiburr_tls_test
    SOURCES tests/tls_test.c LIBS OpenSSL::SSL ARGS ${MODULE} ${TEST_MODULE})
  # Small async job stacks: the AVX2 and the forced-scalar provider.
  kaiburr_add_test(async-tls kaiburr_async_test
    SOURCES tests/async_test.c LIBS OpenSSL::SSL ARGS ${MODULE} ${TEST_MODULE})
  kaiburr_add_test(fuzz-smoke kaiburr_fuzz_test
    SOURCES tests/fuzz_kem.c LIBS kaiburr_ref ARGS ${MODULE})

  add_executable(kaiburr_timing_test tests/timing_test.c)
  target_include_directories(kaiburr_timing_test PRIVATE src tests)
  target_link_libraries(kaiburr_timing_test PRIVATE kaiburr_ref OpenSSL::Crypto m)
  if(KAIBURR_ENABLE_TIMING_TESTS)
    add_test(NAME timing COMMAND kaiburr_timing_test)
    if(KAIBURR_ENABLE_AVX2)
      kaiburr_add_test(avx2-timing kaiburr_avx2_timing_test
        SOURCES tests/timing_test.c LIBS kaiburr_avx2 m DEFS KAIBURR_TEST_AVX2)
    endif()
  endif()

  # Constant-time check: run the real code under Valgrind with secrets marked
  # as undefined. The control run proves that a leak would be reported.
  find_program(KAIBURR_VALGRIND valgrind)
  check_c_source_compiles(
    "#include <valgrind/memcheck.h>\nint main(void) { return RUNNING_ON_VALGRIND; }"
    KAIBURR_HAVE_MEMCHECK_H)
  if(KAIBURR_VALGRIND AND KAIBURR_HAVE_MEMCHECK_H
     AND NOT CMAKE_C_FLAGS MATCHES "-fsanitize")
    foreach(backend IN ITEMS ref avx2)
      if(backend STREQUAL "ref" OR KAIBURR_ENABLE_AVX2)
        kaiburr_add_backend(kaiburr_ct_${backend} ${backend} KAIBURR_CT_TEST)
        add_executable(kaiburr_ct_taint_${backend}
          tests/ct_taint.c ${kaiburr_ct_${backend}_OBJECTS}
          $<$<BOOL:${KAIBURR_ENABLE_AVX2}>:src/cpu.c>)
        target_include_directories(kaiburr_ct_taint_${backend} PRIVATE src)
        target_compile_definitions(kaiburr_ct_taint_${backend} PRIVATE
          KAIBURR_CT_BACKEND=${backend} ${KAIBURR_BACKEND_DEFINITIONS})
        add_test(NAME ct-taint-${backend}
          COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/ct_taint.sh
            ${KAIBURR_VALGRIND} $<TARGET_FILE:kaiburr_ct_taint_${backend}>)
        set_tests_properties(ct-taint-${backend} PROPERTIES SKIP_RETURN_CODE 77)
      endif()
    endforeach()
  endif()

  # Every object must carry the CET property, or the linker drops it from the
  # module. The check applies only if the compiler has CET enabled.
  if(KAIBURR_ENABLE_AVX2 AND KAIBURR_GNU_LIKE AND UNIX AND NOT APPLE)
    set(CMAKE_REQUIRED_FLAGS_SAVED "${CMAKE_REQUIRED_FLAGS}")
    if(KAIBURR_HAVE_CET)
      set(CMAKE_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS} -fcf-protection=full")
    endif()
    check_c_source_compiles(
      "#if !defined(__CET__) || __CET__ != 3\n#error\n#endif\nint main(void) { return 0; }"
      KAIBURR_CET_ENABLED)
    set(CMAKE_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS_SAVED}")
    find_program(KAIBURR_READELF NAMES ${CMAKE_READELF} readelf)
    if(KAIBURR_CET_ENABLED AND KAIBURR_READELF)
      add_test(NAME avx2-cet-notes
        COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/cet_notes.sh
          ${KAIBURR_READELF} ${kaiburr_avx2_OBJECTS}
        COMMAND_EXPAND_LISTS)
    endif()
  endif()

  if(stack_graph_configs)
    set(stack_objects "")
    foreach(backend IN ITEMS ref avx2)
      if(backend STREQUAL "ref" OR KAIBURR_ENABLE_AVX2)
        foreach(dimension IN LISTS KAIBURR_DIMENSIONS)
          list(APPEND stack_objects --variant kaiburr_${backend}_${dimension}
            $<TARGET_OBJECTS:kaiburr_${backend}_${dimension}>
            $<TARGET_OBJECTS:kaiburr_${backend}_keccak>)
        endforeach()
      endif()
    endforeach()
    if(KAIBURR_MULTI_CONFIG)
      set(stack_test_configs CONFIGURATIONS ${stack_graph_configs})
    endif()
    add_test(NAME stack-usage COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/stack_usage.py
      ${stack_objects} ${stack_test_configs} COMMAND_EXPAND_LISTS)
  endif()

  if(KAIBURR_ENABLE_FUZZERS)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
      message(FATAL_ERROR "KAIBURR_ENABLE_FUZZERS requires Clang")
    endif()
    # The provider is linked in, so that its code contributes to coverage. The
    # caller's CMAKE_C_FLAGS must include -fsanitize=fuzzer-no-link; see
    # scripts/run-libfuzzer.sh.
    add_executable(kaiburr_fuzz_kem tests/fuzz_kem.c
      ${KAIBURR_PROVIDER_SOURCES} ${KAIBURR_BACKEND_OBJECTS})
    target_compile_definitions(kaiburr_fuzz_kem PRIVATE
      KAIBURR_FUZZER ${KAIBURR_BACKEND_DEFINITIONS})
    target_include_directories(kaiburr_fuzz_kem PRIVATE src tests)
    target_link_options(kaiburr_fuzz_kem PRIVATE -fsanitize=fuzzer)
    target_link_libraries(kaiburr_fuzz_kem PRIVATE OpenSSL::Crypto)
  endif()
endif()

# ---------------------------------------------------------------------------
# Examples, SBOM and installation

if(KAIBURR_BUILD_EXAMPLES)
  add_executable(kaiburr_bench examples/benchmark.c)
  target_link_libraries(kaiburr_bench PRIVATE OpenSSL::Crypto)
endif()

if(KAIBURR_GENERATE_SBOM)
  file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/kaiburr-openssl-version.c
    "#include <stdio.h>\n#include <openssl/crypto.h>\nint main(void) { puts(OpenSSL_version(OPENSSL_VERSION)); return 0; }\n")
  add_executable(kaiburr_openssl_version
    ${CMAKE_CURRENT_BINARY_DIR}/kaiburr-openssl-version.c)
  target_link_libraries(kaiburr_openssl_version PRIVATE OpenSSL::Crypto)
  add_custom_target(sbom ALL
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/generate-sbom.sh
      ${CMAKE_CURRENT_BINARY_DIR} ${CMAKE_CURRENT_SOURCE_DIR}
      $<TARGET_FILE:kaiburr> ${CMAKE_C_COMPILER} ${CMAKE_INSTALL_LIBDIR}
      $<TARGET_FILE:kaiburr_openssl_version> ${CMAKE_INSTALL_DOCDIR}
    DEPENDS kaiburr kaiburr_openssl_version
    BYPRODUCTS ${CMAKE_CURRENT_BINARY_DIR}/sbom.json
    COMMENT "Generating the provider SBOM")
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/sbom.json
    DESTINATION ${CMAKE_INSTALL_DOCDIR})
  install(CODE "message(STATUS \"Validate with: scripts/validate-release.sh <prefix> <prefix>/${CMAKE_INSTALL_LIBDIR}/ossl-modules/kaiburr.so <prefix>/${CMAKE_INSTALL_DOCDIR} ${CMAKE_INSTALL_LIBDIR}\")")
endif()

install(TARGETS kaiburr LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}/ossl-modules)
# The install, SBOM, and release validator use the same source-relative paths.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS scripts/package-docs.txt)
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/scripts/package-docs.txt" package_docs)
foreach(path IN LISTS package_docs)
  get_filename_component(subdir "${path}" DIRECTORY)
  install(FILES "${path}" DESTINATION "${CMAKE_INSTALL_DOCDIR}/${subdir}")
endforeach()
