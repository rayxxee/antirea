if(ANTIREA_BUILD_LLVM_PASS AND MIRAGE_PLATFORM STREQUAL "linux")
  find_program(ANTIREA_INTEG_LLVM_DIS NAMES "llvm-dis-${LLVM_VERSION_MAJOR}" llvm-dis HINTS "${LLVM_TOOLS_BINARY_DIR}")
  find_program(ANTIREA_INTEG_LLVM_OPT NAMES "opt-${LLVM_VERSION_MAJOR}" opt HINTS "${LLVM_TOOLS_BINARY_DIR}")

  add_test(
    NAME phase7_end_to_end_integration
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/run_integration.sh"
                 "${CMAKE_BINARY_DIR}/bin"
                 "${CMAKE_BINARY_DIR}/lib"
                 "${CMAKE_SOURCE_DIR}/profiles"
                 "${CMAKE_C_COMPILER}"
                 "${ANTIREA_INTEG_LLVM_DIS}"
                 "${ANTIREA_INTEG_LLVM_OPT}"
                 "${CMAKE_CURRENT_SOURCE_DIR}/sample_target.c"
  )
  set_tests_properties(phase7_end_to_end_integration PROPERTIES
    PASS_REGULAR_EXPRESSION "0 failed"
  )
endif()
