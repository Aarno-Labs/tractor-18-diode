//===-- ir_utils.h ---------------------------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
//===----------------------------------------------------------------------===//
#include "llvm/IR/GlobalVariable.h"

#ifndef DFSAN_UTIL_IR_UTILS_H
#define DFSAN_UTIL_IR_UTILS_H
namespace dfsan_util {
  uint64_t getInstructionID(const llvm::Instruction *I);
  uint64_t getGlobalID(const llvm::GlobalVariable *G);
  uint64_t getArgumentID(const llvm::Argument *A);
  uint64_t getValueID(const llvm::Value *V);
  uint32_t getModuleID(uint64_t InstID);
  unsigned int getWidth(const llvm::Value *V);
  unsigned int getWidth(const llvm::Type *T);


  /// What kind of LLVM object this ID refers to. The 4 high bits
  /// of a 64-bit ID are reserved for ID type
  enum class IDType : uint64_t {
    ID_INST           =    0x1000000000000000,
    ID_ARG            =    0x2000000000000000,
    ID_GLOBAL         =    0x3000000000000000,
    ID_FUNCTION       =    0x4000000000000000
  };

  // InstID layout is as follows:
  //   4                32                            28
  // +---------------------------------------------------------------+
  // |TY |           MOD ID              |          INST ID          |
  // +---------------------------------------------------------------+

  // ArgID layout is as follows:
  //   4                32                       20              8
  // +---------------------------------------------------------------+
  // |TY |           MOD ID              |     FN ID         | ARG NO|
  // +---------------------------------------------------------------+

  // Gobal layout is as follows:
  //   4                32                            28
  // +---------------------------------------------------------------+
  // |TY |           MOD ID              |        GLOBAL NUM         |
  // +---------------------------------------------------------------+

  #define ID_TYPE_MASK     0xF000000000000000
  #define ID_MODULE_MASK   0x0FFFFFFFF0000000
  #define ID_FNID_MASK     0x000000000FFFFF00
  #define ID_ARG_NUM_MASK  0x00000000000000FF
}
#endif /* DFSAN_UTIL_IR_UTILS_H */
