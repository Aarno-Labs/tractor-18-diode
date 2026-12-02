//===-- dfsan_parse_sink_utils.cpp -------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Sink utility functions for the parser.
//===----------------------------------------------------------------------===//

#include "dfsan_parse.h"
#include "dfsan_parse_sym.h"
#include "dfsan_parse_common.h"
#include "dfsan_parse_logging.h"
#include "dfsan_parse_symstate.h"
#include "dfsan_parse_expr_utils.h"
#include "dfsan_parse_sink_utils.h"
#include "loop_handler_sym.h"
#include "dfsan/dfsan_utils/require.h"
#include "dfsan/dfsan_utils/dfsan_utils.h"
#include "dfsan/dfsan_utils/ir_utils.h"

#include "llvm/IR/Instruction.h"
#include "llvm/IR/Value.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/raw_ostream.h"

using namespace llvm;
using namespace dfsan_util;

namespace __dfsan {

void addDataSink(SymState &State,
                 std::vector<SinkData::TaintedData> &TaintedBytes,
                 uint64_t Address, Instruction *Inst) {
  addDataSink(State, TaintedBytes, Address, Inst, 0);
}

void addDataSink(SymState &State,
                 std::vector<SinkData::TaintedData> &TaintedBytes,
                 uint64_t Address, Instruction *Inst, uint64_t WriteSize) {
  SinkData *TheSink =
      new SinkData(getInstructionID(Inst), State.CurrBranches, TaintedBytes,
                   Address, getDebugLoc(Inst));
  TheSink->WriteSize = WriteSize;
  State.Sinks.push_back(TheSink);

  DEBUG_STR("\tCreated new data sink: %p\n", (void *) TheSink);
  DEBUG_STR("\tData Sink has %lu branches\n", TheSink->Branches.size());
}

void addMemorySink(SymState &State, uint64_t InstrID, uint64_t PtrAddr,
                   Value *Ptr, bool IsWriteOp, Instruction *OrigInst) {
  VERBOSE_IR(errs() << "\tTrying to add memory sink for Ptr " << *Ptr << "\n");
  const char *DebugStr = IsWriteOp ? "store" : "load";
  _unused(DebugStr);

  const BufferOp *Buffer = State.findBuffer(PtrAddr);
  require_void_msg(Buffer,
                   format("\tCouldn't find buffer for %s at %#lx\n",
                          DebugStr, PtrAddr));

  VERBOSE_STR("\t\tGot buffer %p for %s at address %p\n",
              (const void *)Buffer, DebugStr, PtrAddr);

  Expected<LoopSummarizedExpr> ExprInLoopInfo =
      State.LoopHandler.tryGetLoopInfo(Ptr);

  if (ExprInLoopInfo) {
    FrameInfo *ValidWithin = ExprInLoopInfo->ValidWithin;
    if (ValidWithin->InstrsWithLoopOps.count(OrigInst)) {
      incStat("Averted Sink Because Loop Analysis");
      return;
    }

    incStat("Successful Loop Analysis");
    Sink *TheSink =
        new SinkLoopIndex(InstrID, State.CurrBranches, ExprInLoopInfo->Expr,
                          std::move(ExprInLoopInfo->LoopMaxExprs), Buffer,
                          IsWriteOp, getDebugLoc(OrigInst));
    ValidWithin->InstrsWithLoopOps.insert(OrigInst);
    State.Sinks.push_back(TheSink);
    DEBUG_STR("\tCreated new %s loop index sink: %p\n",
              DebugStr, (void *)TheSink);
    return;
  }

  std::string LoopAnalysisFailedBecause;
  handleAllErrors(ExprInLoopInfo.takeError(),
                  [&](const StringError &SE) {
                     LoopAnalysisFailedBecause = std::string(SE.getMessage());
                  });

  std::optional<z3::expr> Expr = State.getExprFor(Ptr, ExprType::base);

  require_void_msg(Expr, "\tCouldn't get expression for Ptr\n");

  if (!exprContainsVar(*Expr)) {
    errs() << "WARNING: Found expr without variable for Memory Sink for'\n'";
    errs() << *Ptr << "\n";
    return;
  }

  bool InLoop = isInLoop(State, OrigInst);
  incStatIf(InLoop, "Failed Loop Analysis");

  Sink *TheSink = new SinkIndex(InstrID, State.CurrBranches, *Expr, Buffer,
                                IsWriteOp, InLoop, LoopAnalysisFailedBecause,
                                getDebugLoc(OrigInst));

  State.Sinks.push_back(TheSink);

  DEBUG_STR("\tCreated new %s index sink: %p\n", DebugStr, (void *)TheSink);
  DEBUG_STR("\t%s sink has %lu branches\n", DebugStr, TheSink->Branches.size());
}

void addMemTransferSink(SymState &State, uint64_t InstrID,
                        Value *DestVal, uint64_t DestAddr,
                        Value *NumVal, uint64_t Num, uint64_t Width,
                        Instruction *Inst) {
  VERBOSE_IR(errs() << "\tTrying to add memory transfer sink for Ptr "
                    << *DestVal << " for " << *NumVal << " elements\n");

  std::optional<z3::expr> DestExpr = State.getExprFor(DestVal, ExprType::base);
  std::optional<z3::expr> NumExpr = State.getExprFor(NumVal, ExprType::base);

  require_void_msg(DestExpr && NumExpr, "\tCouldn't get expr for Dest or Num");

  if(!exprContainsVar(*DestExpr) && !exprContainsVar(*NumExpr)) {
    errs() << "WARNING: Size and destination expressions don't have "
           << "variables for Memory Transfer Sink\n";
    errs() << "Destination Expression: " << DestExpr->to_string() << "\n";
    errs() << "Num Expression: " << NumExpr->to_string() << "\n";
  }

  const BufferOp *Buffer = State.findBuffer(DestAddr);
  if (!Buffer) {
    DEBUG_STR("\tCouldn't find buffer at %#lx\n", DestAddr);
    return;
  }

  VERBOSE_STR("\t\tGot buffer %p for address %p\n",
              (const void *)Buffer, DestAddr);

  z3::expr WidthExpr =
      State.Ctx.bv_val((uint64_t)Width, getWidth(NumVal));
  z3::expr SizeExpr = *NumExpr * WidthExpr;
  SinkMemTransfer *TheSink = new SinkMemTransfer(InstrID, State.CurrBranches,
                                                 *DestExpr, DestAddr,
                                                 SizeExpr, Num * Width, Buffer,
                                                 getDebugLoc(Inst));
  State.Sinks.push_back(TheSink);
  assert(State.CurrBranches.empty() && "std::swap doesn't do what we think");

  DEBUG_STR("\tCreated new memory transfer sink: %p\n", (void*)TheSink);
  DEBUG_STR("\tMem Transfer Sink has %lu branches\n", TheSink->Branches.size());
}

void addOverReadSink(SymState &State, uint64_t InstrID,
                     Value *SrcVal, uint64_t SrcAddr,
                     Value *NumVal, uint64_t Num, uint64_t Width,
                     Instruction *Inst) {
  VERBOSE_IR(errs() << "\tTrying to add OverRead sink for Ptr " << *SrcVal
                    << " for " << *NumVal << " elements\n");
  std::optional<z3::expr> SrcExpr = State.getExprFor(SrcVal, ExprType::base);
  std::optional<z3::expr> NumExpr = State.getExprFor(NumVal, ExprType::base);

  release_assert(
      SrcExpr && NumExpr,
      "SrcExpr and NumExpr should have been added to the "
      "deps map, so something is very wrong here");
  if(!exprContainsVar(*SrcExpr) && !exprContainsVar(*NumExpr)) {
    errs() << "WARNING: Size and source expressions don't have "
           << "variables for Over Read Sink'\n'";
    errs() << "Source: " << SrcExpr->to_string() << "\n";
    errs() << "Size: " << NumExpr->to_string() << "\n";
  }

  const BufferOp *Buffer = State.findBuffer(SrcAddr);
  if (!Buffer) {
    DEBUG_STR("\tCouldn't find buffer at %#lx\n", SrcAddr);
    return;
  }

  VERBOSE_STR("\t\tGot buffer %p for address %p\n",
              (const void *)Buffer, SrcAddr);

  z3::expr WidthExpr =
      State.Ctx.bv_val((uint64_t)Width, getWidth(NumVal));
  z3::expr SizeExpr = *NumExpr * WidthExpr;
  SinkOverRead *TheSink = new SinkOverRead(InstrID, State.CurrBranches,
                                           *SrcExpr, SrcAddr,
                                           SizeExpr, Num * Width,
                                           Buffer, getDebugLoc(Inst));
  State.Sinks.push_back(TheSink);

  DEBUG_STR("\tCreated new over read sink: %p\n", (void*)TheSink);
  DEBUG_STR("\tOver Read Sink has %lu branches\n", TheSink->Branches.size());
}

} // namespace __dfsan
