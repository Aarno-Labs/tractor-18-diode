include_directories(../..)

find_package(Z3 4.5)
find_package(ZLIB REQUIRED)

set(LLVM_COMPILE_FLAGS ${SANITIZER_COMMON_CFLAGS})

# We use stdlib. These are necessary to allow that
string(REPLACE "-nostdinc++" "" LLVM_COMPILE_FLAGS "${LLVM_COMPILE_FLAGS}")
list(APPEND LLVM_COMPILE_FLAGS -DSANITIZER_COMMON_NO_REDEFINE_BUILTINS)

# Paranoia, enable address sanitizer on debug builds
if (CMAKE_BUILD_TYPE STREQUAL "Debug")
  list(APPEND LLVM_COMPILE_FLAGS -fsanitize=address)
endif()

set(DFSAN_PARSER_SOURCES
  dfsan_parse.cpp
  dfsan_parse_io.cpp
  dfsan_parse_common.cpp
  dfsan_parse_scev.cpp
  dfsan_parse_symstate.cpp
  dfsan_parse_string_utils.cpp
  dfsan_parse_expr_utils.cpp
  dfsan_parse_memory_utils.cpp
  dfsan_parse_op_utils.cpp
  dfsan_parse_sink_utils.cpp
  dfsan_parse_json.cpp
  scev_to_expr.cpp
  loop_handler_sym.cpp)

add_llvm_executable(dfsan_parse
  ${DFSAN_PARSER_SOURCES})

target_include_directories(dfsan_parse SYSTEM PRIVATE "${Z3_INCLUDE_DIR}")

target_link_libraries(dfsan_parse
  PRIVATE
  DfsanUtils
  LLVMSupport
  LLVMSymbolize
  LLVMIRReader
  LLVMCore
  LLVMAnalysis
  ${Z3_LIBRARIES}
  ZLIB::ZLIB
)

# Paranoia, enable address sanitizer on debug builds
if (CMAKE_BUILD_TYPE STREQUAL "Debug")
  target_link_libraries(dfsan_parse PRIVATE -fsanitize=address)
endif()

install(TARGETS dfsan_parse
        RUNTIME DESTINATION bin)
