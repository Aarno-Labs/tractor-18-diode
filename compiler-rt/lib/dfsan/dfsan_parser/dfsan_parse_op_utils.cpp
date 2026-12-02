//===-- dfsan_parse_op_utils.cpp ---------------------------------------==//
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

#include "dfsan_parse.h"
#include "dfsan_parse_sym.h"
#include "dfsan_parse_logging.h"
#include "dfsan_parse_symstate.h"
#include "dfsan_parse_op_utils.h"
#include "dfsan_parse_expr_utils.h"
#include "dfsan_parse_memory_utils.h"
#include "dfsan_parse_sink_utils.h"
#include "dfsan/dfsan_utils/require.h"
#include "dfsan/dfsan_utils/dfsan_utils.h"

#include "llvm/IR/Instruction.h"
#include "llvm/IR/Value.h"
#include "llvm/Support/Casting.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/raw_ostream.h"

using namespace llvm;
using namespace dfsan_util;

namespace __dfsan {

// If the value doesn't have an op associated with it,
// Walk up the IR to build an expression for the value.
// If walking the IR does not return an expression (if,
// say, the expression depends on a vector), return nullptr
Op *getOpFor(SymState &State, Value *V, ExprType Type, bool FailOK) {
  VERBOSE_IR(errs() << "\tGetting Op object of type " << (int)Type
                    << " for " << *V << "\n");
  // This needs to be done here (And not just in InstToExpr::lookupExprFor)
  // because there are some operations which do not express themselves as
  // expressions. Most notably loads of vectors/more than one operand
  if (Op *TheOp = State.getFromOpsMap(V, Type)) {
    VERBOSE_IR(errs() << "\t\tIt's in the OpsMap, all done\n");
    return TheOp;
  }

  DEBUG_RAW("\tIt's not in the OpsMap, visiting and building expression\n");
  std::optional<z3::expr> Expr = State.getExprFor(V, Type, FailOK);
  if (!Expr) {
    DEBUG_RAW("\tFailed to find op via IR\n");
    return nullptr;
  }

  if (!Expr->is_bv() && !Expr->is_bool()) {
    errs() << "FATAL: expression of sort " << Expr->get_sort().to_string()
           << " for '" << *V << "': " << Expr->to_string() << "\n";
    exit(EXIT_FAILURE);
  }
  ExprOp *TheOp = new ExprOp(*Expr);
  State.Ops.push_back(TheOp);

  DEBUG_STR("\t\tCreated new ExprOp %p\n", (void*)TheOp);
  return TheOp;
}

// If ForSink is true, this means that the pointer for this memory write is
// tainted and we may create a data sink for the data being written if that has
// been requested. If ForSink is false, Inst may (should?) be nullptr
void memoryWriteOperation(SymState &State, Value *Source,
                          uint64_t Dest, uint64_t Size,
                          bool ForSink, Instruction *Inst) {
  // We mark memory as tainted by our operand, not by store instruction itself.
  DEBUG_STR("\tMemoryWriteOperation for address %#lx\n", Dest);

  bool FailOK = State.getExprForCanFail();
  OpsByType WriteOps;
  for (ExprType Type : State.ExprTypes) {
    Op *TheOp = getOpFor(State, Source, Type, FailOK);
    require_cont(TheOp);
    WriteOps[Type] = TheOp;
  }

  // Floating-point operations propagate taint via DFSan shadows but cannot
  // be tracked symbolically (uitofp, fmul, etc. are not modeled as
  // bitvector ops). When the source of a tainted write is an FP value,
  // there is no expression to find — skip rather than crash.
  if (!WriteOps.size() && Source->getType()->isFloatingPointTy()) {
    errs() << "\tSkipping tainted write of FP type — no symbolic expression\n";
    return;
  }

  // -resilient: an unmodeled taint transfer drops the write, not the trace.
  if (!WriteOps.size() && Resilient) {
    errs() << "\tSkipping tainted write with no expression at " << Dest
           << " (resilient): unmodeled taint transfer for '" << *Source
           << "'\n";
    return;
  }

  // If you run into this you may also want to hardcode FailOK to false in the
  // getOpFor call above for more help debugging.
  release_assert(
      WriteOps.size(),
      "Failed to find an op for a tainted write. This can happen due to "
      "functions which transfer taint but not expressions. If you run into "
      "this, please try to figure out which function is causing it instead "
      "of removing this assert\n");

  for (auto TypeOpPair : WriteOps){
    Op *SrcOp = TypeOpPair.second;
    ExprType Type = TypeOpPair.first;

    if (LoadOp *Load = dyn_cast<LoadOp>(SrcOp)) {
      // See if we're doing the slow version of a memtransfer, and if so copy
      // over the memory contents. This can happen when compound objects are
      // returned from functions. Instead of a memtransfer, we end up with a
      // Load, Return, Store sequence.
      VERBOSE_STR(
          "\t\tOperand is a load, copying memory range starting at %#lx and "
          "extending %x bytes\n", Load->Addr, Size);
      release_assert(
          Load->Sz == Size,
          format("Doing a write from a load (%p) with a mismatching size. "
                "Load size: %lu Store size: %lu\n",
                (void *)Load, Load->Sz, Size));
      for (uint64_t I = 0; I < Size; ++I) {
        if (!Load->Memory.count(I)) {
          VERBOSE_STR("\tSkipping untainted byte %#lx\n", Dest + I);
          continue;
        }
        VERBOSE_STR("\tWriting to byte %#lx\n", Dest + I);
        State.Memory[Dest + I][Type] = Load->Memory[I];
      }
    } else {
      markMemory(State, SrcOp, Dest, Size, Type);
    }
  }

  // ForSink simply means that the store address is tainted. However we don't
  // know what kind of taint that is, so we need to check that we actually got
  // base taint before creating the sink.
  if (!ForSink || !wantDataSinks() || !WriteOps.count(ExprType::base)) {
    return;
  }

  Op *SrcOp = WriteOps.at(ExprType::base);
  ExprOp *EOp = dyn_cast<ExprOp>(SrcOp);

  // -resilient: a store sink with a load-only operand is dropped, not fatal.
  if (!EOp && Resilient) {
    errs() << format("\tSkipping store data sink at %#lx without an "
                     "expression (resilient)\n", Dest);
    return;
  }

  release_assert(
      EOp,
      format("Got memory write data sink at address %#lx "
             "without an expression. Operand is %p with type %d\n",
             Dest, (void *)SrcOp, SrcOp->getKind()));

  std::vector<SinkData::TaintedData> V;
  V.emplace_back(0, EOp->Expr);
  addDataSink(State, V, Dest, Inst);
}

// Creates a LoadOp object which reads 'size' bytes from the passed address, or
// nullptr if the memory isn't tainted by Type.
//
// It does this by looking at the tainted memory and making a copy of the source
// bytes that are tainted.  If ConcreteVal is provided, it is stored in the
// LoadOp so that getLoadExpr can use it to fill in untainted bytes when the
// load is partially tainted.
//
// If ForSink is true, the pointer for this memory read is also tainted and we
// may create a data sink for the data being read (if the user wanted us to
// report data sinks). If ForSink is false, Inst may (should?) be nullptr.
LoadOp *memorySrcOperation(SymState &State, uint64_t Addr, uint64_t Size,
                           bool ForSink, Instruction *Inst, ExprType Type,
                           std::optional<uint64_t> ConcreteVal) {
  DEBUG_STR("\tBuilding memory source operation for addr %#lx + %lu bytes\n",
            Addr, Size);

  bool CreateSink = ForSink && wantDataSinks() && Type == ExprType::base;
  std::vector<SinkData::TaintedData> ExprsForTaintedBytes;
  LoadMemoryMap LoadedMem(Size);

  for (uint64_t i = 0; i < Size; i++) {
    if (!State.Memory.count(Addr + i)) {
      VERBOSE_STR("\tIgnoring untainted byte %#lx\n", Addr + i);
      continue;
    }

    const MemWrites &Ms = State.Memory[Addr + i];
    require(Ms.count(Type), nullptr);
    const MemWrite M = Ms.at(Type);
    release_assert(M.SrcOp,
                   format("Address %#lx has a memwrite but doesn't have an operand\n",
                          Addr + i));

    LoadedMem[i] = M;
    VERBOSE_STR("\tLoading from tainted byte %#lx. Op is %p\n", Addr +i, M.SrcOp);

    if (CreateSink) {
      std::optional<z3::expr> Expr = getExprForByte(State, M);
      release_assert(
          Expr,
          format("Couldn't get expression to create sink for tainted "
                 "byte %lu. Offset %lu Op %p\n",
                 i, M.Offset, (void *)M.SrcOp));
      ExprsForTaintedBytes.emplace_back(i, *Expr);
    }
  }

  // const DILocation *Loc = getDebugLoc(Inst);
  //release_assert(LoadedMem.size(),
  //               format("Reading from untainted memory range %#lx - %#lx. "
  //                      "Load at %s:%d:%d\n", Addr, Addr + Size,
  //                      getPath(Loc).c_str(), getLine(Loc), getCol(Loc)));

  LoadOp *OutOp = new LoadOp(Addr, Size, std::move(LoadedMem), ConcreteVal);
  VERBOSE_STR("\tCreated LoadOp %p for address %#lx with %lu tainted bytes\n",
              (void *)OutOp, OutOp->Addr, OutOp->Memory.size());

  if (CreateSink) {
    // Since we can only be called if we know some of the data being loaded is
    // tainted then we should have gotten some expressions for those bytes.
    //
    // This is a bit redundant since we already assert if there are no tainted
    // bytes and we can't get the expression for a single byte, but I'm being
    // overly paranoid at the moment to try to get this code right. We can relax
    // this later to an assert.
    release_assert(ExprsForTaintedBytes.size(),
                   format("Didn't get any tainted bytes for data sink at "
                          "Address %#lx\n", Addr));
    addDataSink(State, ExprsForTaintedBytes, Addr, Inst);
  }

  return OutOp;
}

} // namespace __dfsan
