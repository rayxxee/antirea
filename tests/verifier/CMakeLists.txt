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
  find_program(ANTIREA_LLVM_DIS NAMES "llvm-dis-${LLVM_VERSION_MAJOR}" llvm-dis HINTS "${LLVM_TOOLS_BINARY_DIR}")
  find_program(ANTIREA_LLVM_OPT NAMES "opt-${LLVM_VERSION_MAJOR}" opt HINTS "${LLVM_TOOLS_BINARY_DIR}")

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

  add_test(
    NAME phase3_pass2_env_cff
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/test_pass2_env_cff.sh"
                 "${CMAKE_BINARY_DIR}/bin"
                 "${CMAKE_BINARY_DIR}/lib"
                 "${CMAKE_C_COMPILER}"
                 "${ANTIREA_LLVM_DIS}"
  )
  set_tests_properties(phase3_pass2_env_cff PROPERTIES
    PASS_REGULAR_EXPRESSION "0 failed"
  )

  add_test(
    NAME phase4_pass3_poly_mba
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/test_pass3_poly_mba.sh"
                 "${CMAKE_BINARY_DIR}/bin"
                 "${CMAKE_BINARY_DIR}/lib"
                 "${CMAKE_C_COMPILER}"
                 "${ANTIREA_LLVM_DIS}"
                 "${ANTIREA_LLVM_OPT}"
  )
  set_tests_properties(phase4_pass3_poly_mba PROPERTIES
    PASS_REGULAR_EXPRESSION "0 failed"
  )

  add_test(
    NAME phase5_pass4_pass5
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/test_pass4_pass5.sh"
                 "${CMAKE_BINARY_DIR}/bin"
                 "${CMAKE_BINARY_DIR}/lib"
                 "${CMAKE_C_COMPILER}"
                 "${ANTIREA_LLVM_DIS}"
  )
  set_tests_properties(phase5_pass4_pass5 PROPERTIES
    PASS_REGULAR_EXPRESSION "0 failed"
  )
endif()
