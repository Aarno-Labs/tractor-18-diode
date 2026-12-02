//===-- dfsan_parse_memory_utils.h -------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Low-level memory manipulation utility functions for the parser.
//===----------------------------------------------------------------------===//

#ifndef DFSAN_PARSE_MEMORY_UTILS_H
#define DFSAN_PARSE_MEMORY_UTILS_H

#include <cstdint>

namespace llvm {
class Instruction;
}

namespace __dfsan {

struct SymState;
class Op;
enum class ExprType : int;

void markByte(SymState &State, uint64_t Addr, uint64_t Offset,
              Op *SrcOp, ExprType Type);

void markMemory(SymState &State, Op *Op, uint64_t Addr, uint64_t Size,
                ExprType Type);

void copyMemory(SymState &State, uint64_t Src,
                uint64_t Dest, uint64_t Size,
                bool ForSink=false, llvm::Instruction *Inst=nullptr);

} // namespace __dfsan

#endif // DFSAN_PARSE_MEMORY_UTILS_H
