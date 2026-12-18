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
    layers/ethernetLayer.c
    layers/networkLayer.c
    layers/transportLayer.c
    analysis/deviceTracker.c
    common/logger.c
    common/udp_sender.c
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
endif()

# Build type configuration
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# Debug flags
set(CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG} -g -O0 -DDEBUG")
set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -O2")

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

