add_executable(test_profile_schema test_profile_schema.cpp)

target_link_libraries(test_profile_schema
  PRIVATE
    mirage_profile
    nlohmann_json
)

target_include_directories(test_profile_schema PRIVATE
  ${CMAKE_SOURCE_DIR}/lib/pass
)

add_test(NAME phase0_profile_schema COMMAND test_profile_schema)
set_tests_properties(phase0_profile_schema PROPERTIES
  PASS_REGULAR_EXPRESSION "0 failed"
)

if(ANTIREA_BUILD_LLVM_PASS AND MIRAGE_PLATFORM STREQUAL "linux")
  add_test(
    NAME phase2_pass1_ephemeral
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/test_pass1_ephemeral.sh"
                 "${CMAKE_BINARY_DIR}/bin"
                 "${CMAKE_BINARY_DIR}/lib"
                 "${CMAKE_C_COMPILER}"
  )
  set_tests_properties(phase2_pass1_ephemeral PROPERTIES
    PASS_REGULAR_EXPRESSION "0 failed"
  )
endif()
