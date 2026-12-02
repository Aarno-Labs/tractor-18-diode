include_directories(../..)
set(LLVM_COMPILE_FLAGS ${SANITIZER_COMMON_CFLAGS})

# We use stdlib. These are necessary to allow that
string(REPLACE "-nostdinc++" "" LLVM_COMPILE_FLAGS "${LLVM_COMPILE_FLAGS}")
list(APPEND LLVM_COMPILE_FLAGS -DSANITIZER_COMMON_NO_REDEFINE_BUILTINS)

add_llvm_library(DfsanUtils
  ir_to_z3.cpp
  mergeable_range.cpp
  ir_utils.cpp
  dfsan_proto.cpp
  dfsan_utils.cpp
  stats.cpp

  LINK_LIBS
  LLVMSupport
  LLVMCore
  ${Z3_LIBRARIES}
)

target_include_directories(DfsanUtils SYSTEM PRIVATE "${Z3_INCLUDE_DIR}")
