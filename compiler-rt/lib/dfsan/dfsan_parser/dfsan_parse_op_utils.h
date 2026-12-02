//===-- dfsan_parse_op_utils.h -----------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Operation utility functions for the parser.
//===----------------------------------------------------------------------===//

#ifndef DFSAN_PARSE_OP_UTILS_H
#define DFSAN_PARSE_OP_UTILS_H

#include <optional>
#include <cstdint>
#include <z3++.h>

namespace llvm {
class Value;
class Instruction;
}

namespace __dfsan {

struct SymState;
class Op;
class LoadOp;
enum class ExprType : int;

Op *getOpFor(SymState &State, llvm::Value *V, ExprType Type,
             bool FailOK = false);

void memoryWriteOperation(SymState &State, llvm::Value *Source,
                          uint64_t Dest, uint64_t Size,
                          bool ForSink=false, llvm::Instruction *Inst=nullptr);

LoadOp *memorySrcOperation(SymState &State, uint64_t Addr, uint64_t Size,
                           bool ForSink, llvm::Instruction *Inst,
                           ExprType Type,
                           std::optional<uint64_t> ConcreteVal = std::nullopt);

} // namespace __dfsan

#endif // DFSAN_PARSE_OP_UTILS_H
