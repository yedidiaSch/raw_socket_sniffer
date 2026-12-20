cmake_minimum_required(VERSION 3.10)

project(Sniffer 
    VERSION 1.0.0
    DESCRIPTION "Network Packet Sniffer"
    LANGUAGES C
)

# Set C standard
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Generate compile_commands.json for VS Code IntelliSense
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Compiler warnings
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

# Everything except main.c goes into a library, so tests can link the parsers
set(CORE_SOURCES
    socket/rawSocket.c
    core/packetParser.c
    core/managedMode.c
    core/monitorMode.c
    core/mmapSniffer.c
    core/captureBackend.c
    core/recvBackend.c
    core/pcapBackend.c
    layers/ethernetLayer.c
    layers/networkLayer.c
    layers/transportLayer.c
    analysis/deviceTracker.c
    analysis/flowTable.c
    analysis/netStats.c
    common/logger.c
    common/dashboard_sender.c
)

find_package(Threads REQUIRED)

add_library(sniffer_core STATIC ${CORE_SOURCES})
target_link_libraries(sniffer_core PUBLIC Threads::Threads)
target_include_directories(sniffer_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/common
    ${CMAKE_CURRENT_SOURCE_DIR}/socket
    ${CMAKE_CURRENT_SOURCE_DIR}/core
    ${CMAKE_CURRENT_SOURCE_DIR}/layers
    ${CMAKE_CURRENT_SOURCE_DIR}/analysis
)

# Main executable
add_executable(${PROJECT_NAME} main.c)
target_link_libraries(${PROJECT_NAME} PRIVATE sniffer_core)

# >>> tests
# --- Tests (no root needed) ---
# Built from the same sources with AddressSanitizer + UBSan, so any read past
# the captured length in a parser fails the test instead of passing silently.
option(SNIFFER_BUILD_TESTS "Build offline parser tests" ON)
if(SNIFFER_BUILD_TESTS)
    enable_testing()
    add_executable(test_parsers tests/test_parsers.c ${CORE_SOURCES})
    target_include_directories(test_parsers PRIVATE
        $<TARGET_PROPERTY:sniffer_core,INTERFACE_INCLUDE_DIRECTORIES>)
    target_compile_options(test_parsers PRIVATE -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    target_link_options(test_parsers PRIVATE -fsanitize=address,undefined)
    target_link_libraries(test_parsers PRIVATE Threads::Threads)
    add_test(NAME parsers COMMAND test_parsers)

    add_executable(test_flowtable tests/test_flowtable.c ${CORE_SOURCES})
    target_include_directories(test_flowtable PRIVATE
        $<TARGET_PROPERTY:sniffer_core,INTERFACE_INCLUDE_DIRECTORIES>)
    target_compile_options(test_flowtable PRIVATE -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    target_link_options(test_flowtable PRIVATE -fsanitize=address,undefined)
    target_link_libraries(test_flowtable PRIVATE Threads::Threads)
    add_test(NAME flowtable COMMAND test_flowtable)

    add_executable(test_dashboard_sender tests/test_dashboard_sender.c ${CORE_SOURCES})
    target_include_directories(test_dashboard_sender PRIVATE
        $<TARGET_PROPERTY:sniffer_core,INTERFACE_INCLUDE_DIRECTORIES>)
    target_compile_options(test_dashboard_sender PRIVATE -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    target_link_options(test_dashboard_sender PRIVATE -fsanitize=address,undefined)
    target_link_libraries(test_dashboard_sender PRIVATE Threads::Threads)
    add_test(NAME dashboard_sender COMMAND test_dashboard_sender)

    # ThreadSanitizer (cannot be combined with ASan): data races between the
    # capture workers and the control thread fail this test.
    add_executable(test_concurrency tests/test_concurrency.c ${CORE_SOURCES})
    target_include_directories(test_concurrency PRIVATE
        $<TARGET_PROPERTY:sniffer_core,INTERFACE_INCLUDE_DIRECTORIES>)
    target_compile_options(test_concurrency PRIVATE -fsanitize=thread -O1 -g)
    target_link_options(test_concurrency PRIVATE -fsanitize=thread)
    target_link_libraries(test_concurrency PRIVATE Threads::Threads)
    # setarch -R: TSan's shadow memory needs the classic address layout; recent
    # kernels randomize mmap bases more than it supports ("unexpected memory mapping").
    find_program(SETARCH setarch)
    if(SETARCH)
        add_test(NAME concurrency COMMAND ${SETARCH} ${CMAKE_SYSTEM_PROCESSOR} -R $<TARGET_FILE:test_concurrency>)
    else()
        add_test(NAME concurrency COMMAND test_concurrency)
    endif()
    set_tests_properties(concurrency PROPERTIES ENVIRONMENT "TSAN_OPTIONS=halt_on_error=1")
    # --- capture-backend / benchmark-harness tests (owned by `testing`) ---
    # built from the sources with ASan/UBSan so the pcap parser's bounds checks are verified
    if("core/captureBackend.c" IN_LIST CORE_SOURCES)
        add_executable(test_pcap_backend tests/test_pcap_backend.c ${CORE_SOURCES})
        target_include_directories(test_pcap_backend PRIVATE
            $<TARGET_PROPERTY:sniffer_core,INTERFACE_INCLUDE_DIRECTORIES>)
        target_compile_options(test_pcap_backend PRIVATE -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
        target_link_options(test_pcap_backend PRIVATE -fsanitize=address,undefined)
        target_link_libraries(test_pcap_backend PRIVATE Threads::Threads)
        add_test(NAME pcap_backend COMMAND test_pcap_backend)

        # white-box: includes core/pcapBackend.c itself, so build without it from the list
        set(CORE_SOURCES_NO_PCAP ${CORE_SOURCES})
        list(REMOVE_ITEM CORE_SOURCES_NO_PCAP core/pcapBackend.c)
        add_executable(test_pcap_hash tests/test_pcap_hash.c ${CORE_SOURCES_NO_PCAP})
        target_include_directories(test_pcap_hash PRIVATE
            $<TARGET_PROPERTY:sniffer_core,INTERFACE_INCLUDE_DIRECTORIES>)
        target_compile_options(test_pcap_hash PRIVATE -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
        target_link_options(test_pcap_hash PRIVATE -fsanitize=address,undefined)
        target_link_libraries(test_pcap_hash PRIVATE Threads::Threads)
        add_test(NAME pcap_hash COMMAND test_pcap_hash)
    endif()

    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_FOUND)
        set(WEB_VENV_PY ${CMAKE_CURRENT_SOURCE_DIR}/python/web/.venv/bin/python)
        if(NOT EXISTS ${WEB_VENV_PY})
            set(WEB_VENV_PY ${Python3_EXECUTABLE})
        endif()
        foreach(t gen_pcap schema)
            add_test(NAME py_${t} COMMAND ${Python3_EXECUTABLE} -W ignore ${CMAKE_CURRENT_SOURCE_DIR}/tests/python/test_${t}.py)
        endforeach()
        add_test(NAME py_ui_api COMMAND ${WEB_VENV_PY} -W ignore ${CMAKE_CURRENT_SOURCE_DIR}/tests/python/test_ui_api.py)
        add_test(NAME py_cli COMMAND ${Python3_EXECUTABLE} -W ignore ${CMAKE_CURRENT_SOURCE_DIR}/tests/python/test_cli.py)
        set_tests_properties(py_cli PROPERTIES ENVIRONMENT "SNIFFER_BIN=$<TARGET_FILE:${PROJECT_NAME}>")
        add_test(NAME py_monitor_replay COMMAND ${Python3_EXECUTABLE} -W ignore ${CMAKE_CURRENT_SOURCE_DIR}/tests/python/test_monitor_replay.py)
        set_tests_properties(py_monitor_replay PROPERTIES ENVIRONMENT "SNIFFER_BIN=$<TARGET_FILE:${PROJECT_NAME}>")
        add_test(NAME py_run_bench COMMAND ${Python3_EXECUTABLE} -W ignore ${CMAKE_CURRENT_SOURCE_DIR}/tests/python/test_run_bench.py)
        set_tests_properties(py_run_bench PROPERTIES ENVIRONMENT "BUILD_DIR=${CMAKE_BINARY_DIR}" TIMEOUT 120)
        set_tests_properties(py_ui_api PROPERTIES TIMEOUT 60)
    endif()
endif()
# <<< tests

# Build type configuration
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# Debug flags
set(CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG} -g -O0 -DDEBUG")
set(CMAKE_C_FLAGS_RELEASE "-O3 -DNDEBUG")

# Link-time optimization lets the compiler inline the per-layer parsers into
# the capture loop across translation units.
include(CheckIPOSupported)
check_ipo_supported(RESULT HAVE_IPO OUTPUT IPO_MSG)
if(HAVE_IPO AND CMAKE_BUILD_TYPE STREQUAL "Release")
    set_property(TARGET sniffer_core ${PROJECT_NAME} PROPERTY INTERPROCEDURAL_OPTIMIZATION TRUE)
endif()

# -march=native: enables SSE4.2 CRC32 hashing in the flow table, among others.
# Off by default so a binary built here still runs on an older CPU.
option(SNIFFER_NATIVE "Optimize for the build machine (-march=native)" OFF)
if(SNIFFER_NATIVE)
    target_compile_options(sniffer_core PUBLIC -march=native)
endif()

# Installation rules
install(TARGETS ${PROJECT_NAME}
    RUNTIME DESTINATION bin
)

# Print build info
message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "C Compiler: ${CMAKE_C_COMPILER}")

# Custom run target
add_custom_target(run
    COMMAND $<TARGET_FILE:${PROJECT_NAME}>
    DEPENDS ${PROJECT_NAME}
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    COMMENT "Running ${PROJECT_NAME}..."
    USES_TERMINAL
)


# --- Offline hot-path benchmark (no root): ./build/bench_pipeline ---
add_executable(bench_pipeline bench/bench_pipeline.c)
target_link_libraries(bench_pipeline PRIVATE sniffer_core)
if(HAVE_IPO AND CMAKE_BUILD_TYPE STREQUAL "Release")
    set_property(TARGET bench_pipeline PROPERTY INTERPROCEDURAL_OPTIMIZATION TRUE)
endif()
