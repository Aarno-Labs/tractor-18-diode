//===-- dfsan_parse_memory_utils.cpp -----------------------------------==//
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

#include "dfsan_parse.h"
#include "dfsan_parse_sym.h"
#include "dfsan_parse_logging.h"
#include "dfsan_parse_symstate.h"
#include "dfsan_parse_expr_utils.h"
#include "dfsan_parse_sink_utils.h"
#include "dfsan_parse_memory_utils.h"
#include "dfsan/dfsan_utils/require.h"

#include "llvm/IR/Instruction.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/raw_ostream.h"

using namespace llvm;

namespace __dfsan {

// Mark a single byte in memory as tainted by an operation
void markByte(SymState &State, uint64_t Addr, uint64_t Offset,
              Op *SrcOp, ExprType Type) {
  VERBOSE(
  if (!State.Memory.count(Addr) || !State.Memory[Addr].count(Type)) {
    errs() << format("\t\tMarking byte %#lx with op %p for type %u\n",
                     Addr, SrcOp, int(Type));
  } else {
    errs() << format("\t\tOverwriting tainted memory at %#lx\n", Addr);
  });

  State.Memory[Addr][Type] = MemWrite(SrcOp, Offset);
}

// Marks 'size' bytes in memory starting at address 'addr' as being tainted
// by 'op'.
void markMemory(SymState &State, Op *Op, uint64_t Addr, uint64_t Size,
                ExprType Type) {
  DEBUG_STR("\tMarking tainted memory %#lx + %lu bytes\n", Addr, Size);

  for (uint64_t I = 0; I < Size; ++I) {
    markByte(State, Addr + I, I, Op, Type);
  }
}

// Copies the memory contents of Src to Dest.
// If ForSink is true, this means that the destination pointer or the
// amount of memory being copied is tainted and we may create a data sink
// for the data being copied if that has been requested.
void copyMemory(SymState &State, uint64_t Src,
                uint64_t Dest, uint64_t Size,
                bool ForSink, Instruction *Inst) {
  std::vector<SinkData::TaintedData> TaintedBytes;
  bool CreateSink = ForSink && wantDataSinks();

  if (PrintStats)
    State.NumCopyMemoryBytes += Size;

  // Copy the tainted memory from source to destination.
  for (uint64_t I = 0; I < Size; I++) {
    // If CreateSink is true, this should still be okay since the memcpy
    // may be copying some tainted memory and some untainted. Whomever
    // processes the data sink will have to make sure that they realize
    // this is happening.
    if (!State.Memory.count(Src + I)) {
      VERBOSE_STR("\tSrc memory %#lx is untainted, not writing to %#lx\n",
                  Src + I, Dest + I);
      continue;
    }
    // This cannot be a reference, because when we do MarkByte below,
    // the entire State.Memory map can shift and this reference becomes
    // invalid. Because c++
    MemWrites Ms = State.Memory[Src + I];
    if (CreateSink && Ms.count(ExprType::base)) {
      const MemWrite &M = Ms.at(ExprType::base);
      std::optional<z3::expr> Expr = getExprForByte(State, M);
      // If the byte is tainted, we should be able to get an expression for it.
      release_assert(
          Expr,
          format("Couldn't get expression for tainted byte %lu. "
                 "Offset %lu Op %p\n",
                 I, M.Offset, (void *)M.SrcOp));
      TaintedBytes.emplace_back(I, *Expr);
    }

    for (const auto &Elt : Ms) {
      ExprType Type = Elt.first;
      const MemWrite &M = Elt.second;
      // Need to call markByte instead of just
      // State.Memory[Dest] = State.Memory[Src]
      // because blindly overwriting stuff leads to bad things, for
      // example, when the memory ranges overlap.
      markByte(State, Dest + I, M.Offset, M.SrcOp, Type);
    }
  }

  if (!CreateSink) {
    return;
  }
  // This can happen if we're doing a memcpy of untainted memory.
  // memtransfers are always logged even if their data is not tainted.
  if (TaintedBytes.empty()) {
    DEBUG_RAW("\tNo tainted data being copied for sink\n");
    return;
  }
  addDataSink(State, TaintedBytes, Dest, Inst);
}

} // namespace __dfsan
