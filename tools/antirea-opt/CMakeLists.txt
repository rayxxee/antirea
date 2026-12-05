# ── antirea-opt CLI ──────────────────────────────────────────────────────────

set(LLVM_LINK_COMPONENTS
  Core
  BitReader
  BitWriter
  Passes
  Support
  Analysis
  TransformUtils
  IRReader
)

add_llvm_tool(antirea-opt
  main.cpp
  AntiREAOptCLI.cpp
)

target_include_directories(antirea-opt
  PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/lib/pass
    ${CMAKE_SOURCE_DIR}/lib/runtime/include
)

if(LLVM_LINK_LLVM_DYLIB AND TARGET LLVM)
  set(_antirea_opt_llvm_libs LLVM)
else()
  llvm_map_components_to_libnames(_antirea_opt_llvm_libs
    Core
    BitReader
    BitWriter
    Passes
    Support
    Analysis
    TransformUtils
    IRReader
  )
endif()

target_link_libraries(antirea-opt
  PRIVATE
    AntiREAPassCore
    mirage_profile
    mirage_runtime
    nlohmann_json
    ${_antirea_opt_llvm_libs}
)

set_target_properties(antirea-opt PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
  EXCLUDE_FROM_ALL FALSE
)
