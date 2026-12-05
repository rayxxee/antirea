# ── mirage_profile (LLVM-independent JSON profile loader/serializer) ─────────
add_library(mirage_profile STATIC
  MirageProfile.cpp
)

set_target_properties(mirage_profile PROPERTIES
  POSITION_INDEPENDENT_CODE ON
  ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib"
)

target_include_directories(mirage_profile
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
)

target_link_libraries(mirage_profile
  PUBLIC
    nlohmann_json
)

# ── AntiREAPassCore & libAntiREAPass (LLVM out-of-tree pass plugin) ─────────
if(ANTIREA_BUILD_LLVM_PASS)
  add_library(AntiREAPassCore STATIC
    AntiREAPass.cpp
    EphemeralStrPass.cpp
    EnvCFFPass.cpp
    PolyMBAPass.cpp
    HoneypotPass.cpp
    DynamicBarrierPass.cpp
    VolatileWipeVerifier.cpp
  )

  set_target_properties(AntiREAPassCore PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib"
  )

  target_include_directories(AntiREAPassCore
    PUBLIC
      ${CMAKE_CURRENT_SOURCE_DIR}
      ${CMAKE_SOURCE_DIR}/lib/runtime/include
  )

  target_link_libraries(AntiREAPassCore
    PUBLIC
      mirage_profile
  )

  # Pass plugin must NOT pull in LLVM as a static dep — it is loaded into
  # the clang/opt process which already has LLVM symbols.
  add_llvm_pass_plugin(AntiREAPass
    AntiREAPassPlugin.cpp
    PARTIAL_SOURCES_INTENDED
    DEPENDS
      intrinsics_gen
  )

  target_link_libraries(AntiREAPass
    PRIVATE
      AntiREAPassCore
      mirage_profile
  )

  # Windows PE/COFF DLLs cannot leave LLVM symbols undefined at link time.
  if(WIN32)
    if(LLVM_LINK_LLVM_DYLIB AND TARGET LLVM)
      target_link_libraries(AntiREAPass PRIVATE LLVM)
    else()
      llvm_map_components_to_libnames(_antirea_plugin_llvm_libs
        Core Support Passes Analysis TransformUtils IRReader
      )
      target_link_libraries(AntiREAPass PRIVATE ${_antirea_plugin_llvm_libs})
    endif()
  endif()

  set_target_properties(AntiREAPass PROPERTIES
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib"
  )
endif()
