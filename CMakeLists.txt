cmake_minimum_required(VERSION 3.20)
project(xc_auth_sdk LANGUAGES C CXX)

add_library(xc_auth_sdk STATIC
    src/LayoutEnvelope.cpp
    src/LeaseTracker.cpp
    src/Nonce.cpp
    src/PipeClient.cpp
    src/TicketVerifier.cpp
    third_party/monocypher/src/monocypher.c
    third_party/monocypher/src/optional/monocypher-ed25519.c)
target_compile_features(xc_auth_sdk PUBLIC cxx_std_17)
target_include_directories(xc_auth_sdk
    PUBLIC include
    PRIVATE
        third_party/json/single_include
        third_party/monocypher/src
        third_party/monocypher/src/optional)
if(WIN32)
    target_link_libraries(xc_auth_sdk PUBLIC bcrypt)
endif()

option(XC_AUTH_SDK_BUILD_TESTS "Build SDK tests" ON)
if(XC_AUTH_SDK_BUILD_TESTS)
    enable_testing()
    add_executable(ticket_verifier_tests tests/TicketVerifierTests.cpp)
    target_link_libraries(ticket_verifier_tests PRIVATE xc_auth_sdk)
    target_include_directories(ticket_verifier_tests PRIVATE
        third_party/json/single_include
        third_party/monocypher/src
        third_party/monocypher/src/optional)
    target_compile_definitions(ticket_verifier_tests PRIVATE
        XC_AUTH_TEST_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/test-vectors")
    add_test(NAME ticket_verifier_tests COMMAND ticket_verifier_tests)
endif()
