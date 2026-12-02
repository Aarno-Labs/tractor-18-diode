//===-- dfsan_parse_scev.cpp -------------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Parser module to build symbolic expressions for all operations in a trace
// file. Uses information stored in the IR to allow much less logging, and
// uses z3 for expressions.
//
// Note: SymState method implementations are in dfsan_parse_symstate.cpp
//===----------------------------------------------------------------------===//
#include <algorithm>
#include <cctype>

#define JSON_NOEXCEPTION
#include "dfsan/dfsan_utils/json.hpp"

#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/IR/Instruction.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/PatternMatch.h"
#include "llvm/Support/xxhash.h"

#include <z3++.h>

#include "dfsan_parse.h"
#include "dfsan_parse_sym.h"
#include "dfsan_parse_json.h"
#include "dfsan_parse_symstate.h"
#include "dfsan_parse_op_utils.h"
#include "dfsan_parse_sink_utils.h"
#include "dfsan_parse_expr_utils.h"
#include "dfsan_parse_memory_utils.h"
#include "dfsan_parse_string_utils.h"
#include "dfsan/dfsan_utils/dfsan_proto.h"
#include "dfsan/dfsan_utils/dfsan_utils.h"
#include "dfsan/dfsan_utils/require.h"
#include "dfsan/dfsan_utils/ir_utils.h"
#include "loop_handler_sym.h"

using namespace llvm;
using namespace llvm::PatternMatch;
using namespace __dfsan;
using namespace dfsan_util;
using json = nlohmann::json;

//===----------------------------------------------------------------------===//
// Message processing
//===----------------------------------------------------------------------===//
typedef struct _GepInfo {
  u64 id;
  u32 label;
  u32 num_var_ops;
  const u64 *op_values;
} GepInfo;

static void *gep__unpack(u32 &Length, const uint8_t *Buf) {
  const Gep *GepIn = (const Gep *) Buf;

  Length -= sizeof(Gep) + (sizeof(const u64) * GepIn->num_var_ops);

  GepInfo *GepOut = (GepInfo *) malloc(sizeof(GepInfo));
  GepOut->id = GepIn->id;
  GepOut->label = GepIn->label;
  GepOut->num_var_ops = GepIn->num_var_ops;
  GepOut->op_values = (const u64 *)(GepIn + 1);

  return (void *) GepOut;
}

//===----------------------------------------------------------------------===//
// Functions to process read messages
//===----------------------------------------------------------------------===//
void load__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  Load *Ld = (Load *) Msg;

  DEBUG_STR("LOAD: id: %lu: source: %#lx label: %u, addr_label: %u\n",
            Ld->id, Ld->addr, Ld->label, Ld->addr_label);

  State.addToFrameMap(Ld->id);

  LoadInst *I = cast<LoadInst>(getInstructionFromID(State, Ld->id));

  if (Ld->label) {
    // XXX: Cache this?
    auto &DL = I->getModule()->getDataLayout();
    uint64_t Sz = DL.getTypeStoreSize(I->getType());

    bool FoundOp = false;

    for (ExprType Type : State.ExprTypes) {
      LoadOp *Op =
          memorySrcOperation(State, Ld->addr, Sz, Ld->addr_label, I, Type,
                             (uint64_t)Ld->value);
      require_cont(Op);
      FoundOp = true;
      State.Ops.push_back(Op);
      State.addToOpsMap(I, Op, Type);
    }

    release_assert(
        FoundOp,
        "Failed to find an op for tainted load. This can happen due to "
        "functions which transfer taint but not expressions. If you run "
        "into this, please try to figure out which function is causing it "
        "instead of removing this assert");
  }

  // If don't care about index expressions or the pointer isn't tainted we're
  // done.
  if (!wantIndices() || !Ld->addr_label) {
    return;
  }

  addMemorySink(State, Ld->id, Ld->addr, I->getPointerOperand(),
                /* isStore = */ false, I);
}

void store__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  Store *St = (Store *) Msg;

  DEBUG_STR("STORE: id: %lu: dest %#lx label: %u, addr_label: %u\n",
          St->id,  St->addr, St->label, St->addr_label);

  State.addToFrameMap(St->id);

  StoreInst *I = cast<StoreInst>(getInstructionFromID(State, St->id));

  if (St->label) {
    // XXX: Cache this?
    Value *Op = I->getValueOperand();
    auto &DL = I->getModule()->getDataLayout();
    uint64_t Sz = DL.getTypeStoreSize(Op->getType());
    assert(Sz && "Tainted store with 0 size?");

    auto Pending = State.PendingImplicitStores.find(St->id);
    if (Pending != State.PendingImplicitStores.end()) {
      // -dfsan-store-implicit: the constant carries the selecting branches'
      // labels; write the ite built by store_implicit__process.
      DEBUG_STR("\tImplicit store: writing ite for %#lx + %lu bytes\n",
                St->addr, Sz);
      markMemory(State, Pending->second, St->addr, Sz, ExprType::base);
      State.PendingImplicitStores.erase(Pending);
    } else if (isa<Constant>(Op)) {
      // A tainted store of a constant with no implicit expression (the
      // selecting branches had no expressions): the bytes are now concrete.
      DEBUG_STR("\tTainted constant store without expression, clearing "
                "%#lx + %lu bytes\n", St->addr, Sz);
      for (uint64_t B = 0; B < Sz; ++B)
        State.Memory.erase(St->addr + B);
    } else {
      memoryWriteOperation(State, Op, St->addr, Sz, St->addr_label, I);
    }
  }

  if (!wantIndices() || !St->addr_label) {
    return;
  }

  addMemorySink(State, St->id, St->addr, I->getPointerOperand(),
                /*isStore = */ true, I);
}

void return__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  Return *Ret = (Return *) Msg;

  DEBUG_STR("RETURN: id: %lu: return %lu label: %u\n", Ret->id,
            Ret->operand, Ret->label);

  State.addToFrameMap(Ret->id);

  // Set the most recent frame as current for this operand
  State.pushFrame(State.getLastReturnedFrameInfo());

  bool FailOK = State.getExprForCanFail();

  Value *RetOperandVal = getValueFromID(State, Ret->operand);

  // Aggregate returns cannot be represented as a single Z3 expression. Walk
  // the insertvalue chain to collect per-field Ops while still in the callee's
  // frame, then forward them to the caller's extractvalue uses after popping.
  if (RetOperandVal->getType()->isAggregateType()) {
    std::map<unsigned, OpsByType> FieldOps;
    InsertValueInst *IVI = dyn_cast<InsertValueInst>(RetOperandVal);
    while (IVI) {
      if (IVI->getIndices().size() == 1) {
        unsigned Idx = IVI->getIndices()[0];
        Value *InsertedVal = IVI->getInsertedValueOperand();
        if (InsertedVal->getType()->isIntegerTy() ||
            InsertedVal->getType()->isPointerTy()) {
          for (ExprType Type : State.ExprTypes) {
            Op *FieldOp = getOpFor(State, InsertedVal, Type, /*FailOK=*/true);
            if (FieldOp)
              FieldOps[Idx][Type] = FieldOp;
          }
        }
      }
      IVI = dyn_cast<InsertValueInst>(IVI->getAggregateOperand());
    }

    State.popFrame();

    Value *RetVal = getValueFromID(State, Ret->id);
    for (User *U : RetVal->users()) {
      ExtractValueInst *EVI = dyn_cast<ExtractValueInst>(U);
      if (!EVI || EVI->getIndices().size() != 1)
        continue;
      unsigned Idx = EVI->getIndices()[0];
      if (!FieldOps.count(Idx))
        continue;
      for (auto &[Type, TheOp] : FieldOps[Idx])
        State.addToOpsMap(EVI, TheOp, Type);
    }
    return;
  }

  // We need to check over all taint types to see which one was the one that
  // tainted this return value. We *should* get at least one though.
  OpsByType Ops;
  for (ExprType Type : State.ExprTypes) {
    // Try to get the return value from the previous frame for this particular
    // taint type.
    Op *TheOp = getOpFor(State, RetOperandVal, Type, FailOK);
    require_cont(TheOp);
    Ops[Type] = TheOp;
  }

  if (!Ops.size() && RetOperandVal->getType()->isFloatingPointTy()) {
    errs() << "\tSkipping tainted return of FP type — no symbolic expression\n";
    State.popFrame();
    return;
  }

  // -resilient: an unmodeled taint transfer drops the return, not the trace.
  if (!Ops.size() && Resilient) {
    errs() << "\tSkipping tainted return with no expression (resilient): "
           << "unmodeled taint transfer for '" << *RetOperandVal << "'\n";
    State.popFrame();
    return;
  }

  // If you run into this you may also want to hardcode FailOK to false in the
  // getOpFor call above for more help debugging.
  release_assert(
      Ops.size(),
      "Failed to find an op for a tainted return. This can happen due to "
      "functions which transfer taint but not expressions. If you run into "
      "this, please try to figure out which function is causing it instead "
      "of removing this assert\n");

  if (ReturnExpr) {
    std::optional<z3::expr> RetExpr =
        State.getExprFor(RetOperandVal, ExprType::base);
    if (RetExpr) {
      Instruction *CallSite = getInstructionFromID(State, Ret->id);
      const DILocation *Loc = getDebugLoc(CallSite);
      std::string Callee;
      if (auto *CB = dyn_cast<CallBase>(CallSite))
        if (Function *F = CB->getCalledFunction())
          Callee = F->getSubprogram() ? F->getSubprogram()->getName().str()
                                      : F->getName().str();
      if (Callee.empty())
        if (auto *RI = dyn_cast<Instruction>(RetOperandVal))
          Callee = RI->getFunction()->getName().str();
      State.Returns.push_back(nlohmann::json{
          {"callee", Callee},
          {"path", dfsan_util::getPath(Loc)},
          {"line", dfsan_util::getLine(Loc)},
          {"col", dfsan_util::getCol(Loc)},
          {"id", (uint64_t)Ret->id},
          {"expression", dfsan_util::exprToNodeName(*RetExpr)}});
    }
  }

  // Remove the most recent frame. It won't be used again (as we only log one
  // return per function invocation)
  State.popFrame();

  Value *RetVal = getValueFromID(State, Ret->id);
  for (auto Elt : Ops) {
    State.addToOpsMap(RetVal, Elt.second, Elt.first);
  }
}

void strcpy__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  StrCpyInfo *Cpy = (StrCpyInfo *)Msg;

  DEBUG_STR("STRCPY: id: %lu dest %#lx dest_arg_num %u src %#lx "
            "src_arg_num: %u len %lu\n",
            Cpy->id, Cpy->dest, Cpy->dest_arg_num, Cpy->src,
            Cpy->src_arg_num, Cpy->size);
  // +1 for end null byte
  copyMemory(State, Cpy->src, Cpy->dest, Cpy->size + 1);

  require_void(wantStringSinks());

  // - See if we have a string associated with the memory at Cpy->src.
  // - If not, create a new one.
  // - Create a string sink with:
  //   - Destination buffer information
  //   - Any expressions related to the string
  //   - Any expressions related to the bytes in the string
  StringExpr *SrcStr = getStringAt(State, Cpy->src);
  StringExpr *DestStr;
  if (SrcStr) {
    DestStr = new StringExpr(*SrcStr);
  } else {
    DestStr = State.getStringExpr(Cpy->id, Cpy->dest, Cpy->size);
  }

  require_void_msg(DestStr, "Untainted strncpy, skipping");

  Instruction *Call = getInstructionFromID(State, Cpy->id);
  Value *Src = Call->getOperand(Cpy->src_arg_num);
  std::optional<z3::expr> SrcExpr = State.getExprFor(Src, ExprType::base, true);
  // SrcExpr includes the concrete address for the start of the string.
  // Compute an expression for the relative position of the source pointer
  // within that string.
  // The reason we have the concrete address be part of the expression is to
  // allow us to check for nullptrs in string operations.
  std::optional<z3::expr> SrcOffsetExpr;
  if (!SrcExpr) {
    VERBOSE_Z3(errs() << "\tNo expression for src pointer, "
                      << "hardcoding offset to 0\n");
    SrcOffsetExpr = State.Ctx.bv_val(0, 64);
  } else {
    SrcOffsetExpr = *SrcExpr - State.Ctx.bv_val((uint64_t)Cpy->src, 64);
  }

  // XXX: We should handle the case where dest is not the start of DestBuffer,
  // but since that doesn't show up in pupnp, ignoring for now. Also, if we're
  // writing to farther into the dest buffer, we're overflowing more, not less

  // Find the target buffer to add the string to.
  // We will have to add the destination string to this buffer so it cannot
  // be const. Doing the const_cast seems like a better solution than removing
  // const-ness from all the BufferOp and a-list operations #rabbithole
  // XXX: Perhaps we'll have to consider adding non-const versions of all those
  // functions.
  const BufferOp *ConstDestBuffer = State.findBuffer(Cpy->dest);
  release_assert(
      ConstDestBuffer,
      format("No destination buffer found for strcpy at address %#lx",
             Cpy->dest));
  BufferOp *DestBuffer = const_cast<BufferOp *>(ConstDestBuffer);
  DestBuffer->addString(DestStr);
  SinkString *TheSink =
      new SinkString(Cpy->id, State.CurrBranches, DestStr, *SrcOffsetExpr,
                     std::nullopt, (uint64_t)-1, DestBuffer,
                     Cpy->num_frames, Cpy->frames);
  State.Sinks.push_back(TheSink);

  DEBUG_STR("\tCreated new string sink: %p\n", (void *) TheSink);
  DEBUG_STR("\tString Sink has %lu branches\n", TheSink->Branches.size());
}

// XXX: Test all this code for both
// - str_size < max_size
// - str_size > max_size
void strncpy__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  StrnCpyInfo *Cpy = (StrnCpyInfo *)Msg;

  DEBUG_STR("STRNCPY: id: %lu dest %#lx dest_arg_num %u src %#lx "
            "src_arg_num %u str_size %lu max_size %lu max_size_arg_num %u "
            "max_size_label %u\n",
            Cpy->id, Cpy->dest, Cpy->dest_arg_num, Cpy->src,
            Cpy->src_arg_num, Cpy->str_size, Cpy->max_size,
            Cpy->max_size_arg_num, Cpy->max_size_label);
  // Structure copied from dfsan_custom.cc:__dfsw_strncpy. Specifically, what
  // this does is the following:
  // Given a str "hello\0", of str_size = 5 and max_size = 8, we end up writing
  // hello\0\0\0
  if (Cpy->str_size < Cpy->max_size) {
    copyMemory(State, Cpy->src, Cpy->dest, Cpy->str_size + 1);

    u64 InitialOffset = Cpy->str_size + 1;
    for (uint64_t I = InitialOffset; I < Cpy->max_size; ++I) {
      u64 Addr = Cpy->dest + I;
      VERBOSE_STR("\tClearing memory %#lx\n", Addr);
      State.Memory.erase(Addr);
    }
  } else {
    copyMemory(State, Cpy->src, Cpy->dest, Cpy->max_size);
  }

  require_void(wantStringSinks());

  // Similar to strcpy except we also take into account information about the
  // length of the copy
  // - See if we have a string associated with the memory at Cpy->src.
  // - If not, create a new one.
  // - If max_size is tainted, get its expression.
  // - Create a string sink with:
  //   - Destination buffer information
  //   - max_size expression (if not tainted, this will be a constant value)
  //   - Any expressions related to the string
  //   - Any expressions related to the bytes in the string
  StringExpr *SrcStr = getStringAt(State, Cpy->src);
  StringExpr *DestStr;
  if (SrcStr) {
    DestStr = new StringExpr(*SrcStr);
  } else {
    DestStr = State.getStringExpr(Cpy->id, Cpy->dest, Cpy->max_size);
  }

  require_void_msg(DestStr, "Untainted strcpy, skipping");

  Instruction *Call = getInstructionFromID(State, Cpy->id);
  Value *Src = Call->getOperand(Cpy->src_arg_num);
  std::optional<z3::expr> SrcExpr = State.getExprFor(Src, ExprType::base, true);
  // SrcExpr includes the concrete address for the start of the string.
  // Compute an expression for the relative position of the source pointer
  // within that string.
  // The reason we have the concrete address be part of the expression is to
  // allow us to check for nullptrs in string operations.
  std::optional<z3::expr> SrcOffsetExpr;
  if (!SrcExpr) {
    VERBOSE_Z3(errs() << "\tNo expression for src pointer, "
                      << "hardcoding offset to 0\n");
    SrcOffsetExpr = State.Ctx.bv_val(0, 64);
  } else {
    SrcOffsetExpr = *SrcExpr - State.Ctx.bv_val((uint64_t)Cpy->src, 64);
  }

  // XXX: We should handle the case where dest is not the start of DestBuffer,
  // but since that doesn't show up in pupnp, ignoring for now. Also, if we're
  // writing to farther into the dest buffer, we're overflowing more, not less

  // Find the target buffer to add the string to.
  // We will have to add the destination string to this buffer so it cannot
  // be const. Doing the const_cast seems like a better solution than removing
  // const-ness from all the BufferOp and a-list operations #rabbithole
  // XXX: Perhaps we'll have to consider adding non-const versions of all
  // those functions.
  const BufferOp *ConstDestBuffer = State.findBuffer(Cpy->dest);
  release_assert(
      ConstDestBuffer,
      format("No destination buffer found for strncpy at address %#lx",
             Cpy->dest));
  BufferOp *DestBuffer = const_cast<BufferOp *>(ConstDestBuffer);
  DestBuffer->addString(DestStr);
  // Get expression for the maximum number of bytes that will be copied.
  // - If it's tainted it can be an additional way to overflow the destination
  // buffer.
  // - If it's not tainted it would be a constraint on whether we can have
  // an overflow or not.
  std::optional<z3::expr> MaxSizeExpr = std::nullopt;
  if (Cpy->max_size_label) {
    Instruction *Call = getInstructionFromID(State, Cpy->id);
    Value *MaxSize = Call->getOperand(Cpy->max_size_arg_num);
    VERBOSE_IR(errs() << "\tGot strncpy length value: " << *MaxSize << "\n");
    MaxSizeExpr = State.getExprFor(MaxSize, ExprType::base);
    release_assert(MaxSizeExpr || State.wasMemtransferTainted(MaxSize),
                   format("Couldn't get expression for strncpy length "
                          "even though it's tainted. Label %u ID %lu",
                          Cpy->max_size_label, getValueID(MaxSize)));
  } else {
    // XXX: Consider adding test for this scenario?
    VERBOSE_Z3(errs() << "\tstrncpy max_length is not tainted. "
                      << "Creating concrete value for it: "
                      << Cpy->max_size << "\n");
    // The python side expects this to be an Int expression
    MaxSizeExpr = State.Ctx.bv_val((uint64_t)Cpy->max_size, 64);
  }

  SinkString *TheSink =
      new SinkString(Cpy->id, State.CurrBranches, DestStr, *SrcOffsetExpr,
                     MaxSizeExpr, Cpy->max_size, DestBuffer,
                     Cpy->num_frames, Cpy->frames);
  State.Sinks.push_back(TheSink);

  DEBUG_STR("\tCreated new string sink: %p\n", (void *) TheSink);
  DEBUG_STR("\tString Sink has %lu branches\n", TheSink->Branches.size());
}

void strdup__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  StrDup *Dup = (StrDup *)Msg;

  DEBUG_STR("STRDUP: id %lu src %#lx len %lu addr %#lx\n", Dup->id, Dup->src,
            Dup->size, Dup->addr);

  // +1 for the NUL: an empty strdup must still map a findable 1-byte range
  z3::expr Expr = State.Ctx.bv_val((uint64_t) Dup->size + 1, 64);
  BufferOp *Buffer = new BufferOp(Dup->id, Expr,
                                  Dup->size + 1, Dup->addr);
  State.Ops.push_back(Buffer);
  State.addMappedMemory(Buffer);

  copyMemory(State, Dup->src, Dup->addr, Dup->size + 1);
}

static std::string getIndexVarName(const std::string &Needle,
                                    const z3::expr &Start,
                                    std::string StringName) {
  return formatv("{0}{1}_{2}_{3}_{4}", IndexOfPrefix, StringName,
                 Start.hash(), xxHash64(Needle));
}

// Model strchr/memchr of a tainted needle over a constant haystack: the
// result is an ite chain yielding the first matching byte's address or NULL.
static bool tryTaintedNeedle(SymState &State, StrIndexOfInfo *IndexOf,
                             Instruction *Call) {
  require(IndexOf->substr_len == 1, false);
  auto *CI = dyn_cast<CallBase>(Call);
  Function *Callee = CI ? CI->getCalledFunction() : nullptr;
  require(Callee && CI->arg_size() >= 2, false);
  StringRef Name = Callee->getName();
  Name.consume_front("__dfsw_");
  Name.consume_front("__dfso_");
  bool IsStrchr = Name == "strchr";
  require(IsStrchr || Name == "memchr", false);

  StringRef Hay;
  Value *HayVal = CI->getArgOperand(IndexOf->str_arg_num);
  require(getConstantStringInfo(HayVal, Hay, /*TrimAtNul=*/false), false);
  uint64_t Len = IndexOf->str_len;
  require(Hay.size() >= Len, false);

  // Literals get no ALLOC record; record the address so later pointer
  // arithmetic against the literal resolves to the same base.
  const DataLayout &DL = Call->getModule()->getDataLayout();
  APInt Off(64, 0);
  auto *GV = dyn_cast<GlobalVariable>(
      HayVal->stripAndAccumulateConstantOffsets(DL, Off, true));
  if (GV && !State.getGlobalExpr(GV)) {
    uint64_t GAddr = IndexOf->str_addr - Off.getZExtValue();
    z3::expr GExpr = State.Ctx.bv_val(GAddr, 64);
    State.addGlobalExpr(GV, GExpr);
  }

  std::optional<z3::expr> Needle = dfsan_util::ensureBv(
      State.Ctx, State.getExprFor(CI->getArgOperand(1), ExprType::base, true),
      /*intOk=*/true);
  require(Needle, false);

  VERBOSE_STR("\tTainted needle over constant haystack at %#lx (%lu bytes)\n",
              IndexOf->str_addr, Len);

  // strchr compares the sign-extended char to the int and matches the
  // terminator for c == 0; memchr compares the low byte.
  z3::context &Ctx = State.Ctx;
  unsigned W = Needle->get_sort().bv_size();
  z3::expr Base = Ctx.bv_val((uint64_t)IndexOf->str_addr, 64);
  z3::expr Result = Ctx.bv_val((uint64_t)0, 64);
  if (IsStrchr)
    Result = z3::ite(*Needle == Ctx.bv_val(0, W), Base + Ctx.bv_val(Len, 64),
                     Result);
  for (uint64_t I = Len; I-- > 0;) {
    z3::expr Match =
        IsStrchr ? (*Needle == Ctx.bv_val((int)(signed char)Hay[I], W))
                 : (Needle->extract(7, 0) ==
                    Ctx.bv_val((unsigned)(unsigned char)Hay[I], 8));
    Result = z3::ite(Match, Base + Ctx.bv_val(I, 64), Result);
  }
  VERBOSE_Z3(errs() << format("\tExpression:\n\t  %s\n",
                              EXPR_TO_STR(Result, "\n\t  ")));

  ExprOp *TheOp = new ExprOp(Result);
  State.Ops.push_back(TheOp);
  State.addToOpsMap(getValueFromID(State, IndexOf->id), TheOp,
                    ExprType::base);
  return true;
}

void strindexof__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  StrIndexOfInfo *IndexOf = (StrIndexOfInfo *)Msg;

  DEBUG_STR("STRINDEXOF: id %lu str_arg_num %u str_addr %#lx str_len %lu "
            "substr_len %lu substr %#lx -- %s\n",
            IndexOf->id, IndexOf->str_arg_num, IndexOf->str_addr,
            IndexOf->str_len, IndexOf->substr_len, IndexOf->substr,
            IndexOf->substr);

  // We need to:
  // - Add a constraint to the target StringExpr for the indexof
  // - Create an Op so that our return value can be used e.g. for pointer
  // arithmetic or into a strncpy operation
  const BufferOp *TargetBuffer = State.findBuffer(IndexOf->str_addr);
  Instruction *Call = getInstructionFromID(State, IndexOf->id);
  if (!TargetBuffer) {
    // Only heap allocations and array-shaped globals/allocas are registered,
    // so any string op can miss (literals, stack structs, SSO strings).
    // memchr/strnlen misses are routine; a str* miss may be a missing ALLOC.
    auto *CI = dyn_cast<CallBase>(Call);
    Function *Callee = CI ? CI->getCalledFunction() : nullptr;
    StringRef CalleeName = Callee ? Callee->getName() : "";
    bool Routine = CalleeName.contains("memchr") ||
                   CalleeName.contains("strnlen");
    if (!Routine)
      WARN(errs() << format("\tNo buffer found for strindexof at address "
                            "%#lx; synthesizing from str_len %lu\n",
                            IndexOf->str_addr, IndexOf->str_len));
    else
      VERBOSE_STR("\tNo buffer found for strindexof at address %#lx; "
                  "synthesizing from str_len %lu\n",
                  IndexOf->str_addr, IndexOf->str_len);

    // Synthesize a BufferOp sized to str_len, which is exactly the region
    // the callee was asked to search.
    // Note: the tainted bytes in this region will be surfaced as a "string"
    // in the calcs output (via the StringExpr attached below), even though the
    // buffer isn't a C string. This is a labelling artefact — the INDEX_VAR
    // and offset expressions derived from it are still correct.
    z3::expr SizeExpr = State.Ctx.bv_val((uint64_t)IndexOf->str_len, 64);
    BufferOp *Synthetic = new BufferOp(
        IndexOf->id, SizeExpr, IndexOf->str_len, IndexOf->str_addr);
    State.Ops.push_back(Synthetic);
    State.addMappedMemory(Synthetic);
    TargetBuffer = Synthetic;
  }

  StringExpr *TargetStr =
      getStringInBuffer(State, TargetBuffer, IndexOf->str_addr);
  if (!TargetStr) {
    TargetStr = State.getStringExpr(IndexOf->id, IndexOf->str_addr,
                                     IndexOf->str_len);
    if (!TargetStr && tryTaintedNeedle(State, IndexOf, Call))
      return;
    require_void_msg(TargetStr, "Untainted IndexOf, skipping");

    VERBOSE_STR(
        "\tCreated new StringExpr %p for address %#lx and length %lu\n",
        (void *)TargetStr, IndexOf->str_addr, IndexOf->str_len);
    // Doing const_cast instead of removing const-ness from all the
    // BufferOp and a-list code.
    // XXX: Perhaps we'll have to consider adding non-const versions of all
    // those functions.
    BufferOp *NonConstTargetBuffer = const_cast<BufferOp *>(TargetBuffer);
    NonConstTargetBuffer->addString(TargetStr);
  }

  z3::expr StrLenExpr =
      State.Ctx.bv_const(TargetStr->StrVarName.c_str(), 64);

  // See if we have an expression for the string, in case e.g. it's a chain
  // of strchr or strstr. We'll use that for the offset argument to IndexOf
  Value *StrLenVal = Call->getOperand(IndexOf->str_arg_num);

  std::string VarName;
  std::optional<z3::expr> AddrExpr =
      State.getExprFor(StrLenVal, ExprType::base, true);
  if (!AddrExpr) {
    VERBOSE_Z3(errs() << "\tNo expression for base string, "
                      << "hardcoding address at string start\n");
    // Use IndexOf->str_addr directly: the caller may pass a concrete pointer
    // into the middle of an existing StringExpr (e.g. a strchr result that
    // was not tracked symbolically), in which case str_addr != TargetStr->Addr.
    AddrExpr = State.Ctx.bv_val((uint64_t)IndexOf->str_addr, 64);
    // If we got AddrExpr it should be relative to some index (which is
    // consistant across program runs). If we didn't get AddrExpr, we want to
      // set the 'start' portion of the name to the targetStr, which is
    // consistant across runs. If we set it to the actual expression used as the
      // start (the address of the string), it would change every run, which
      // makes matching branches impossible
    VarName = getIndexVarName(IndexOf->substr, StrLenExpr,
                              TargetStr->StrVarName);
  } else {
    VarName = getIndexVarName(IndexOf->substr, *AddrExpr,
                              TargetStr->StrVarName);
  }

  VERBOSE(errs() << formatv("\tCreated IndexOf. Variable name is {0}\n",
                            VarName));
  z3::expr IndexExpr = State.Ctx.bv_const(VarName.c_str(), 64);

  State.IndexOfInfos[VarName] =
      IndexOfInfo(IndexOf->substr, dfsan_util::exprToNodeName(*AddrExpr),
                  TargetStr->StrVarName, IndexOf->ret_ptr);

  ExprOp *TheOp = new ExprOp(IndexExpr);
  State.Ops.push_back(TheOp);
  Value *IndexOfVal = getValueFromID(State, IndexOf->id);
  State.addToOpsMap(IndexOfVal, TheOp, ExprType::base);

}

// This function will:
// - Introduce memtransfer-typed taint to the destination bytes of the passed
// memtransfer object.
// We use this to mimic what the runtime code did when the memtransfer was
// executed. This taint may eventually flow to an output function, in which case
// we know we have found a potential information leak path.
// - Create an OverRead sink to represent the memtransfer operation which is
//   potentially affected (at this point we just know that one of its
//   parameters is tainted).
static void handleOverRead(SymState &State, Value *Src, Value *Num,
                           Value *Dest, MemTransfer *Mem, Instruction *I) {
  OverReadOp *Op = new OverReadOp(Mem->dest);
  State.Ops.push_back(Op);

  // We added taint in the runtime code, so need to do the same in the parser.
  // This allows us to build symbolic expressions for the output bytes, starting
  // from the memtransfer operation.
  markMemory(State, Op, Mem->dest, Mem->n * Mem->width,
             ExprType::memtransfer);

  // Add source pointer to deps map
  z3::expr SrcConcreteExpr =
      State.Ctx.bv_val((uint64_t)Mem->src, getWidth(Src));
  State.addToDepsMap(Src, SrcConcreteExpr);

  // Add size to deps map
  z3::expr NumConcreteExpr =
      State.Ctx.bv_val((uint64_t)Mem->n, getWidth(Num));
  State.addToDepsMap(Num, NumConcreteExpr);

  // Create the over_read sink
  addOverReadSink(State, Mem->id, Src, Mem->src, Num, Mem->n, Mem->width,
                  I);
}

void mem_transfer__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  MemTransfer *Mem = (MemTransfer *)Msg;

  DEBUG_STR(
      "MEMTRANSFER: id: %lu: dest %#lx src %#lx n %lu width %u src_label %u "
      "dest_label %u n_label %u, is_overread_taint %u\n",
      Mem->id, Mem->dest, Mem->src, Mem->n, Mem->width,
      Mem->src_label, Mem->dest_label, Mem->n_label, Mem->is_overread_taint);

  State.addToFrameMap(Mem->id);

  // At the moment the definition of 'there's a data sink of interest here' is
  // there's potential for a memory overwrite. We have this separate from
  // CanBeOverWrite: a) to avoid confusion b) because that one also depends on
  // whether the operator is interested in memtransfer sinks or not. We don't
  // create a data sink if there's a potential over read because for those we're
  // not interested in data flowing into the memtransfer, only data flowing out
  // of it.
  bool CanBeDataSink = Mem->dest_label || Mem->n_label;
  Instruction *I = getInstructionFromID(State, Mem->id);

  copyMemory(State, Mem->src, Mem->dest, Mem->n * Mem->width,
             CanBeDataSink, I);

  // In order for this to be a buffer overflow target either the destination
  // pointer or the size must be tainted. We must also be interested in those
  // kinds of sinks.
  bool CanBeOverWrite =
      wantMemTransfers() && (Mem->dest_label || Mem->n_label);

  // In order for this to be a buffer overread target the runtime must have
  // decided to introduce taint here. We must also be interested in those kinds
  // of sinks.
  //
  // The implicit assumption here is that either the source pointer or the
  // number of elements is tainted, and we have a paranoia check for that
  // further down.
  //
  // We also add a sanity check that if the program was run with over read taint
  // being generated, we're being asked to handle those overreads.
  if (Mem->is_overread_taint) {
    release_assert(
        wantOverReads(),
        "Got overread taint without asking for overreads. Don't do that");
  }
  bool CanBeOverRead = wantOverReads() && Mem->is_overread_taint;

  require_void(CanBeOverWrite || CanBeOverRead);

  DEBUG_STR("\tCanBeOverWrite: %d CanBeOverRead: %d\n", CanBeOverWrite,
            CanBeOverRead);

  Value *Dest, *Num, *Src;
  std::tie(Dest, Num, Src) = getMemtransferParameters(I);

  // This could be a chance for an overread. We are going to taint the
  // destination data so that we can see whether it ends up in an output
  // function
  if (CanBeOverRead) {
    // Paranoia.
    release_assert(Mem->src_label || Mem->n_label,
                   "Over read taint was introduced but neither src pointer "
                   "nor num of elements are tainted");
    handleOverRead(State, Src, Num, Dest, Mem, I);
  }

  // Note: no early return for readability purposes
  if (CanBeOverWrite) {
    // Add to the deps map the concrete values for the destination pointer and
    // the size in case they're not tainted.
    z3::expr DestConcreteExpr =
        State.Ctx.bv_val((uint64_t)Mem->dest, getWidth(Dest));
    State.addToDepsMap(Dest, DestConcreteExpr);

    z3::expr NumConcreteExpr =
        State.Ctx.bv_val((uint64_t)Mem->n, getWidth(Num));
    State.addToDepsMap(Num, NumConcreteExpr);

    addMemTransferSink(State, Mem->id, Dest, Mem->dest, Num, Mem->n,
                       Mem->width, I);
  }
}

void mem_set__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  MemSet *Mem = (MemSet *)Msg;

  DEBUG_STR("MEMSET: id: %lu: dest %#lx len %lu label %u\n", Mem->id, Mem->dest,
            Mem->n * Mem->width, Mem->label);

  State.addToFrameMap(Mem->id);

  MemSetInst *I = cast<MemSetInst>(getInstructionFromID(State, Mem->id));

  // For now we don't do data sinks for memsets because we don't consider
  // memsets to be sinks themselves.
  Value *Val = I->getValue();

  bool FailOK = State.getExprForCanFail();
  bool FoundOp = false;
  for (ExprType Type : State.ExprTypes) {
    Op *ValOp = getOpFor(State, Val, Type, FailOK);
    require_cont(ValOp);

    FoundOp = true;
    Op *SrcOp = nullptr;
    uint64_t Offset = -1;

    if (LoadOp *LoadVal = dyn_cast<LoadOp>(ValOp)) {
      // Copy the byte that was loaded to the destination memory.
      const MemWrite &M = LoadVal->Memory[LoadVal->Addr];
      Offset = M.Offset;
      SrcOp = M.SrcOp;
    } else if (ExprOp *ExprVal = dyn_cast<ExprOp>(ValOp)) {
      Offset = 0;
      SrcOp = ExprVal;
    } else {
      errs() << format(
          "FATAL: Unknown Op %p with type %d used as value for "
          "memset with ID %lu\n",
          (void *)ValOp, ValOp->getKind(), Mem->id);
      exit(EXIT_FAILURE);
    }

    for (uint64_t I = 0; I < Mem->n * Mem->width; ++I) {
      // The offset is the same for all the bytes in the destination address
      // because they're supposed to be independent of each other
      // (ie. they're not a block transfer)
      markByte(State, Mem->dest + I, Offset, SrcOp, Type);
    }
  }

  release_assert(
      FoundOp,
      "Failed to find an op for tainted memset value. This can happen "
      "due to functions which transfer taint but not expressions. If "
      "you run into this, please try to figure out which function is "
      "causing it instead of removing this assert");
}

void mem_clear__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  MemClear *Mem = (MemClear *)Msg;

  DEBUG_STR("MEMCLEAR: id: %lu: dest %#lx len %lu\n", Mem->id, Mem->dest,
            Mem->n * Mem->width);

  State.addToFrameMap(Mem->id);

  for (uint64_t I = 0; I < Mem->n * Mem->width; ++I) {
    bool Tainted = State.Memory.erase(Mem->dest + I);
    if (Tainted) {
      VERBOSE_STR("\tDeleted tainted memory %#lx\n", Mem->dest + I);
    }

  }
}

// Pick the source position to report for a conditional terminator.
//
// The terminator's own !dbg comes from clang's getExprLoc() on the condition
// expression, which for a BinaryOperator is the *operator* token. llvm-cov's
// branch region instead spans [getBeginLoc(), end-of-last-token). For
// conditions containing && or ||, clang emits the short-circuit LHS branch
// inside an ApplyDebugLocation scoped to the whole logical-operator node and
// the RHS branch outside it, so the two terminators end up carrying positions
// transposed relative to llvm-cov's ordering. A consumer joining the two by
// (line, column) then matches the *wrong* condition rather than failing to
// match -- e.g. taint on `*psize > 0` credited to the `psize` NULL check.
//
// The instruction that defines the condition (typically the icmp) carries the
// location of its own operator token, which is by construction between the
// operand bounds and therefore inside llvm-cov's range for that condition, and
// in source order. Prefer it, falling back to the terminator when the condition
// is not an instruction (a bare value, a `!`, a call result) or has no location.
static const llvm::DILocation *
getConditionDebugLoc(const llvm::Instruction *Term, const llvm::Value *Cond) {
  if (const auto *CondInst = llvm::dyn_cast_or_null<llvm::Instruction>(Cond))
    if (const llvm::DILocation *Loc = getDebugLoc(CondInst))
      return Loc;
  return getDebugLoc(Term);
}

// Record which loop (if any) a branch belongs to and which of its directions
// leave that loop, so consumers can tell a loop-exit test from any other
// branch without guessing from repeated ids.
// Does taking the edge From->To leave loop L?  At -O0 a short-circuit loop
// condition is several comparison branches feeding a phi of constants in a
// join block whose own branch is untainted and never logged, so follow edges
// through unconditional branches and constant-phi branches until the answer
// is structural.  Undetermined paths count as staying in the loop.
static bool edgeLeavesLoop(Loop *L, BasicBlock *From, BasicBlock *To) {
  BasicBlock *Prev = From, *BB = To;
  for (int Hops = 0; Hops < 16; ++Hops) {
    if (!L->contains(BB))
      return true;
    if (BB == L->getHeader())
      return false;
    Instruction *T = BB->getTerminator();
    BranchInst *Br = dyn_cast_or_null<BranchInst>(T);
    if (!Br)
      return false;
    BasicBlock *Next = nullptr;
    if (Br->isUnconditional()) {
      Next = Br->getSuccessor(0);
    } else {
      Value *C = Br->getCondition();
      if (llvm::PHINode *Phi = dyn_cast<llvm::PHINode>(C)) {
        // Prev is not always a predecessor of BB (the condition phi may live
        // in a block reached through an intermediate hop); 2026-10-29, seen
        // on Tenjin's libcsv Rust module. Undetermined: stays in the loop.
        int Idx = Phi->getBasicBlockIndex(Prev);
        C = Idx >= 0 ? Phi->getIncomingValue(Idx) : nullptr;
      }
      if (ConstantInt *CI = dyn_cast_or_null<ConstantInt>(C))
        Next = Br->getSuccessor(CI->isOne() ? 0 : 1);
    }
    if (!Next)
      return false;
    Prev = BB;
    BB = Next;
  }
  return false;
}

static void annotateLoop(SymState &State, Instruction *Inst, BranchOp *Op) {
  LoopInfo &LI = State.getAnalysisInfo(Inst->getFunction())->LI;
  Loop *L = LI.getLoopFor(Inst->getParent());
  if (!L)
    return;
  const Instruction *HeaderTerm = L->getHeader()->getTerminator();
  uint64_t HeaderID = HeaderTerm ? dfsan_util::getInstructionID(HeaderTerm) : 0;
  Op->Loop = HeaderID ? std::to_string(HeaderID)
                      : (Inst->getFunction()->getName() + ":" +
                         L->getHeader()->getName()).str();
  Op->LoopDepth = L->getLoopDepth();
  BasicBlock *BB = Inst->getParent();
  if (BranchInst *Br = dyn_cast<BranchInst>(Inst)) {
    bool TrueExits = edgeLeavesLoop(L, BB, Br->getSuccessor(0));
    bool FalseExits = edgeLeavesLoop(L, BB, Br->getSuccessor(1));
    Op->LoopExiting = TrueExits || FalseExits;
    if (TrueExits != FalseExits)
      Op->ExitDir = TrueExits ? 1 : 0;
  } else if (SwitchInst *Sw = dyn_cast<SwitchInst>(Inst)) {
    for (auto &C : Sw->cases())
      if (edgeLeavesLoop(L, BB, C.getCaseSuccessor()))
        Op->ExitCases.push_back(C.getCaseValue()->getLimitedValue());
    Op->DefaultExits = edgeLeavesLoop(L, BB, Sw->getDefaultDest());
    Op->LoopExiting = Op->DefaultExits || !Op->ExitCases.empty();
  }
}

// ---------------------------------------------------------------------------
// Constant-continuation hint.
//
// A byte-at-a-time compare against a constant string (libgit2 git__prefixcmp,
// any `while (*s++ == *p++)` loop) records only the iterations that ran: the
// trace ends at the first mismatch, so a solver that flips the mismatching
// byte learns the next constant byte only from the next run, one byte per
// run.  When the untainted operand of the compare is a load through a
// pointer that walks a constant string (a PHI stepping by one from a global,
// or from an argument that every call site passes a constant global for),
// the rest of that string is known statically.  The hint is the conjunction
// pinning the input bytes that follow the compared one to that remainder,
// attached to the branch record as "continuation".
// ---------------------------------------------------------------------------

static Value *stripIntCasts(Value *V) {
  while (CastInst *C = dyn_cast<CastInst>(V))
    V = C->getOperand(0);
  return V;
}

// The constant string a global (or a constant GEP into one) holds, without
// the terminator; false when it is not a constant string.
static bool constantStringOf(Value *V, std::string &Out) {
  V = V->stripPointerCasts();
  uint64_t Off = 0;
  if (GEPOperator *GEP = dyn_cast<GEPOperator>(V)) {
    Value *Ptr = GEP->getPointerOperand()->stripPointerCasts();
    GlobalVariable *PG = dyn_cast<GlobalVariable>(Ptr);
    if (!PG)
      return false;
    APInt O(64, 0);
    if (!GEP->accumulateConstantOffset(PG->getParent()->getDataLayout(), O))
      return false;
    Off = O.getZExtValue();
    V = PG;
  }
  GlobalVariable *G = dyn_cast<GlobalVariable>(V);
  if (!G || !G->hasInitializer())
    return false;
  ConstantDataSequential *CDS = dyn_cast<ConstantDataSequential>(G->getInitializer());
  if (!CDS || !CDS->isString())
    return false;
  StringRef S = CDS->getAsString();
  if (Off >= S.size())
    return false;
  S = S.substr(Off);
  size_t Nul = S.find('\0');
  Out = std::string(Nul == StringRef::npos ? S : S.substr(0, Nul));
  return true;
}

// The byte load behind a compare operand.  Optimised code compares the i8
// load (through casts); -O0 code spills it to a local (`s = *str++`) and
// compares a reload of that local, so a load from an alloca is followed to
// the byte load stored into it (one such store, ignoring others such as a
// tolower() result).
static LoadInst *resolveByteLoad(Value *V) {
  LoadInst *L = dyn_cast<LoadInst>(stripIntCasts(V));
  if (!L)
    return nullptr;
  if (L->getType()->isIntegerTy(8))
    return L;
  AllocaInst *A = dyn_cast<AllocaInst>(L->getPointerOperand()->stripPointerCasts());
  if (!A)
    return nullptr;
  LoadInst *Found = nullptr;
  for (User *U : A->users()) {
    StoreInst *St = dyn_cast<StoreInst>(U);
    if (!St || St->getPointerOperand()->stripPointerCasts() != A)
      continue;
    LoadInst *B = dyn_cast<LoadInst>(stripIntCasts(St->getValueOperand()));
    if (!B || !B->getType()->isIntegerTy(8))
      continue;
    if (Found && Found != B)
      return nullptr;
    Found = B;
  }
  return Found;
}

// The pointer *P* walks a base one byte at a time.  Optimised: a PHI whose
// incoming values are the base and a GEP of the PHI by a constant 1.  -O0:
// a load from an alloca whose stores are the base and a GEP by 1 of a load
// from that alloca.  Returns the base (an argument or a global).
static Value *byteWalkBase(Value *P) {
  P = P->stripPointerCasts();
  std::vector<Value *> Incoming;
  Value *Self = nullptr;          // the PHI, or the alloca the pointer lives in
  if (llvm::PHINode *Phi = dyn_cast<llvm::PHINode>(P)) {
    Self = Phi;
    for (unsigned I = 0; I < Phi->getNumIncomingValues(); ++I)
      Incoming.push_back(Phi->getIncomingValue(I));
  } else if (LoadInst *LP = dyn_cast<LoadInst>(P)) {
    AllocaInst *A = dyn_cast<AllocaInst>(LP->getPointerOperand()->stripPointerCasts());
    if (!A)
      return nullptr;
    Self = A;
    for (User *U : A->users())
      if (StoreInst *St = dyn_cast<StoreInst>(U))
        if (St->getPointerOperand()->stripPointerCasts() == A)
          Incoming.push_back(St->getValueOperand());
  } else {
    return nullptr;
  }
  auto IsSelf = [&](Value *V) {
    V = V->stripPointerCasts();
    if (V == Self)
      return true;
    if (LoadInst *L = dyn_cast<LoadInst>(V))
      return L->getPointerOperand()->stripPointerCasts() == Self;
    return false;
  };
  Value *Base = nullptr;
  for (Value *InRaw : Incoming) {
    Value *In = InRaw->stripPointerCasts();
    if (IsSelf(In))
      continue;
    if (GEPOperator *GEP = dyn_cast<GEPOperator>(In)) {
      if (IsSelf(GEP->getPointerOperand()) && GEP->getNumIndices() == 1 &&
          GEP->getSourceElementType()->isIntegerTy(8)) {
        ConstantInt *Step = dyn_cast<ConstantInt>(GEP->getOperand(1));
        if (Step && Step->isOne())
          continue;
      }
      return nullptr;
    }
    if (Base && Base != In)
      return nullptr;
    Base = In;
  }
  return Base;
}

// A call operand traced back through -O0 spills: a load from an alloca
// with exactly one store becomes the stored value, repeatedly.
static Value *throughSpills(Value *V) {
  for (int Depth = 0; Depth < 4; ++Depth) {
    V = V->stripPointerCasts();
    LoadInst *L = dyn_cast<LoadInst>(V);
    if (!L)
      return V;
    AllocaInst *A = dyn_cast<AllocaInst>(L->getPointerOperand()->stripPointerCasts());
    if (!A)
      return V;
    Value *Stored = nullptr;
    for (User *U : A->users())
      if (StoreInst *St = dyn_cast<StoreInst>(U))
        if (St->getPointerOperand()->stripPointerCasts() == A) {
          if (Stored)
            return V;             // more than one store: not a plain spill
          Stored = St->getValueOperand();
        }
    if (!Stored)
      return V;
    V = Stored;
  }
  return V;
}

// The constant strings *Base* may hold: itself when it is a constant global,
// or every constant global passed for it when it is an argument -- through
// wrappers that forward their own argument (git__prefixncmp -> prefixcmp).
static void candidateStrings(SymState &State, Value *Base,
                             std::vector<std::string> &Out, int Depth = 0) {
  std::string S;
  if (constantStringOf(Base, S)) {
    Out.push_back(S);
    return;
  }
  llvm::Argument *A = dyn_cast<llvm::Argument>(Base);
  if (!A || Depth > 3)
    return;
  Function *F = A->getParent();
  unsigned N = A->getArgNo();
  // Call sites live in other translation units: look the function up by
  // name in every module loaded so far (the caller's is, it ran first).
  for (auto &M : State.Modules) {
    Function *FM = M.second->getFunction(F->getName());
    if (!FM)
      continue;
    for (User *U : FM->users()) {
      CallBase *CB = dyn_cast<CallBase>(U);
      if (!CB || CB->getCalledOperand()->stripPointerCasts() != FM ||
          N >= CB->arg_size())
        continue;
      Value *Arg = throughSpills(CB->getArgOperand(N));
      if (constantStringOf(Arg, S))
        Out.push_back(S);
      else if (isa<llvm::Argument>(Arg))
        candidateStrings(State, Arg, Out, Depth + 1);
    }
  }
}

#define CONT_DEBUG(...)                                                        \
  do {                                                                         \
    if (getenv("DFSAN_PARSE_CONT_DEBUG"))                                      \
      fprintf(stderr, __VA_ARGS__);                                            \
  } while (0)

static std::optional<z3::expr>
constStringContinuation(SymState &State, uint64_t BranchID, Value *Cond) {
  CmpInst *Cmp = dyn_cast<CmpInst>(Cond);
  if (!Cmp || !Cmp->isIntPredicate() || !Cmp->isEquality()) {
    CONT_DEBUG("cont %lu: not an int equality compare\n", BranchID);
    return std::nullopt;
  }

  // Tainted side: a logged load (its op has the address).  Untainted side: a
  // load through a byte-walking pointer.
  LoadOp *Tainted = nullptr;
  LoadInst *Untainted = nullptr;
  Value *UntaintedVal = nullptr;
  for (unsigned I = 0; I < 2 && !Untainted; ++I) {
    LoadInst *LT = resolveByteLoad(Cmp->getOperand(I));
    LoadInst *LU = resolveByteLoad(Cmp->getOperand(1 - I));
    if (!LT || !LU)
      continue;
    Op *OT = State.getFromOpsMap(LT, ExprType::base);
    Op *OU = State.getFromOpsMap(LU, ExprType::base);
    if (OT && !OU && isa<LoadOp>(OT)) {
      Tainted = cast<LoadOp>(OT);
      Untainted = LU;
      UntaintedVal = Cmp->getOperand(1 - I);
    }
  }
  if (!Tainted) {
    CONT_DEBUG("cont %lu: no (tainted load, untainted load) operand pair\n", BranchID);
    return std::nullopt;
  }

  Value *Base = byteWalkBase(Untainted->getPointerOperand());
  if (!Base) {
    CONT_DEBUG("cont %lu: untainted load pointer is not a byte walk\n", BranchID);
    return std::nullopt;
  }
  std::vector<std::string> Cands;
  candidateStrings(State, Base, Cands);
  if (Cands.empty()) {
    CONT_DEBUG("cont %lu: no constant-string candidates for the base\n", BranchID);
    return std::nullopt;
  }

  // The compared constant byte, and its index: how many times this compare
  // ran in this frame.
  std::optional<z3::expr> UExpr = State.getExprFor(UntaintedVal, ExprType::base);
  if (!UExpr || !UExpr->is_numeral()) {
    CONT_DEBUG("cont %lu: untainted operand has no concrete value\n", BranchID);
    return std::nullopt;
  }
  uint64_t UVal = UExpr->get_numeral_uint64() & 0xff;
  std::vector<uint64_t> &Seq = State.getStackFrame()->CmpConstSeq[BranchID];
  Seq.push_back(UVal);
  size_t K = Seq.size() - 1;

  // Candidates consistent with every byte seen so far; the hint is the part
  // of the remainder they all share.
  std::string Rest;
  bool First = true;
  for (const std::string &C : Cands) {
    if (C.size() <= K)
      continue;
    bool Ok = true;
    for (size_t I = 0; I <= K && Ok; ++I)
      Ok = ((uint8_t)C[I] == Seq[I]);
    if (!Ok)
      continue;
    std::string R = C.substr(K + 1);
    if (First) {
      Rest = R;
      First = false;
    } else {
      size_t L = 0;
      while (L < Rest.size() && L < R.size() && Rest[L] == R[L])
        ++L;
      Rest.resize(L);
    }
  }
  if (First || Rest.empty()) {
    CONT_DEBUG("cont %lu: %zu candidate(s), none consistent or nothing left (k=%zu)\n",
               BranchID, Cands.size(), K);
    return std::nullopt;
  }
  CONT_DEBUG("cont %lu: k=%zu rest=\"%s\" addr=%#lx\n", BranchID, K, Rest.c_str(),
             Tainted->Addr);

  // Pin the following input bytes to the remainder, as far as their
  // expressions are known.
  std::optional<z3::expr> Hint;
  for (size_t J = 0; J < Rest.size(); ++J) {
    uint64_t Addr = Tainted->Addr + 1 + J;
    if (!State.Memory.count(Addr) || !State.Memory[Addr].count(ExprType::base)) {
      CONT_DEBUG("cont %lu: no memory expression at %#lx\n", BranchID, Addr);
      break;
    }
    std::optional<z3::expr> ByteExpr =
        getExprForByte(State, State.Memory[Addr].at(ExprType::base));
    if (!ByteExpr || !ByteExpr->is_bv() || ByteExpr->get_sort().bv_size() != 8)
      break;
    z3::expr Eq = (*ByteExpr == State.Ctx.bv_val((uint64_t)(uint8_t)Rest[J], 8));
    Hint = Hint ? (*Hint && Eq) : Eq;
  }
  if (Hint)
    VERBOSE_Z3(errs() << format("\tContinuation hint (%zu byte(s)):\n\t  %s\n",
                                Rest.size(), EXPR_TO_STR((*Hint), "\n\t  ")));
  return Hint;
}

void branch__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  Branch *Br = (Branch *)Msg;
  DEBUG_STR("BRANCH: id: %lu: value: %d label: %u\n", Br->id,
            Br->cond_val, Br->label);

  if (!BranchExpr)
    return;

  if (PrintStats)
    State.NumBranchesProcessed++;

  State.addToFrameMap(Br->id);

  BranchInst *Inst = cast<BranchInst>(getInstructionFromID(State, Br->id));
  assert(Inst->isConditional() && "Logged an unconditional branch");

  Value *Cond = Inst->getCondition();

  if (Br->label == 0) {
    // Direction-only record (runtime log_branch_ids): no expression, just
    // which way the branch went, so a caller can see a branch whose
    // condition became constant (a compare that succeeded).
    BoolBranchOp *Dir =
        new BoolBranchOp(Br->id, State.Ctx.bool_val(Br->cond_val),
                         Br->cond_val, getConditionDebugLoc(Inst, Cond));
    Dir->Untainted = true;
    State.Ops.push_back(Dir);
    State.CurrBranches.push_back(Dir);   // "extra" is CurrBranches
    VERBOSE_STR("\tDirection-only branch op %p with id %lu\n", (void*)Dir, Br->id);
    return;
  }

  std::optional<z3::expr> CondExpr =
      ensureBool(State.Ctx, State.getExprFor(Cond, ExprType::base));
  if (!CondExpr) {
    DEBUG_RAW("\tFailed to find expr, not processing branch command\n");
    return;
  }

  if (PrintStats)
    State.NumBranchExprsBuilt++;

  VERBOSE_Z3(errs() << format("\tExpression:\n\t  %s\n",
                              EXPR_TO_STR((*CondExpr), "\n\t  ")));

  BoolBranchOp *TheBranch =
      new BoolBranchOp(Br->id, *CondExpr, Br->cond_val,
                       getConditionDebugLoc(Inst, Cond));
  annotateLoop(State, Inst, TheBranch);
  if (!getenv("DFSAN_PARSE_NO_CONTINUATION"))
    TheBranch->Continuation = constStringContinuation(State, Br->id, Cond);

  State.Ops.push_back(TheBranch);
  State.CurrBranches.push_back(TheBranch);
  VERBOSE_STR("\tBranch op %p with id %lu\n", (void*)TheBranch, Br->id);

  // Update any active value accumulators that depend on this branch.
  State.LoopHandler.updateAccumulators(Inst, *CondExpr);
}

void switch__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  Switch *Sw = (Switch *)Msg;

  DEBUG_STR("Switch: id: %lu: value: %d label: %u\n", Sw->id, Sw->value,
            Sw->label);

  if (!BranchExpr)
    return;

  State.addToFrameMap(Sw->id);

  SwitchInst *Inst = cast<SwitchInst>(getInstructionFromID(State, Sw->id));
  Value *Cond = Inst->getCondition();

  std::optional<z3::expr> CondExpr =
      ensureBv(State.Ctx, State.getExprFor(Cond, ExprType::base));
  if (!CondExpr) {
    DEBUG_RAW("\tFailed to find expr, not processing switch command\n");
    return;
  }

  VERBOSE_Z3(errs() << format("\tExpression:\n\t  %s\n",
                              EXPR_TO_STR((*CondExpr), "\n\t  ")));

  std::vector<s64> Cases;
  for (auto c : Inst->cases()) {
    Cases.push_back(c.getCaseValue()->getLimitedValue());
  }

  SwitchOp *TheSwitch =
      new SwitchOp(Sw->id, *CondExpr, Sw->value, Cases,
                   getConditionDebugLoc(Inst, Cond));
  annotateLoop(State, Inst, TheSwitch);
  State.Ops.push_back(TheSwitch);
  State.CurrBranches.push_back(TheSwitch);
  VERBOSE_STR("Switch op %p with id %lu\n", (void*)TheSwitch, Sw->id);
}

// Helper to create Z3 constraint for a single ctype function
static z3::expr createCtypeConstraint(z3::context &Ctx,
                                       const z3::expr &CharExpr,
                                       uint16_t Mask) {
  z3::expr Result = Ctx.bool_val(false);

  // isalnum - alphanumeric
  if (Mask & 0x0008) {
    Result = Result ||
             (z3::uge(CharExpr, '0') && z3::ule(CharExpr, '9')) ||
             (z3::uge(CharExpr, 'A') && z3::ule(CharExpr, 'Z')) ||
             (z3::uge(CharExpr, 'a') && z3::ule(CharExpr, 'z'));
  }

  // isalpha - alphabetic characters
  if (Mask & 0x0400) {
    Result = Result ||
             (z3::uge(CharExpr, 'A') && z3::ule(CharExpr, 'Z')) ||
             (z3::uge(CharExpr, 'a') && z3::ule(CharExpr, 'z'));
  }

  // isblank - space and tab
  if (Mask & 0x0001)
    Result = Result || CharExpr == ' ' || CharExpr == '\t';

  // iscntrl - control characters
  if (Mask & 0x0002)
    Result = Result || z3::ult(CharExpr, 32) || CharExpr == 127;

  // isdigit - decimal digits
  if (Mask & 0x0800)
    Result = Result || (z3::uge(CharExpr, '0') && z3::ule(CharExpr, '9'));

  // isgraph - graphic characters (printable except space)
  if (Mask & 0x8000)
    Result = Result || (z3::uge(CharExpr, 33) && z3::ule(CharExpr, 126));

  // islower - lowercase letters
  if (Mask & 0x0200)
    Result = Result || (z3::uge(CharExpr, 'a') && z3::ule(CharExpr, 'z'));

  // isprint - printable characters
  if (Mask & 0x4000)
    Result = Result || (z3::uge(CharExpr, 32) && z3::ule(CharExpr, 126));

  // ispunct - punctuation characters
  if (Mask & 0x0004) {
    Result = Result ||
             (z3::uge(CharExpr, 33) && z3::ule(CharExpr, 47)) ||   // !"#$%&'()
                                                                   // *+,-./
             (z3::uge(CharExpr, 58) && z3::ule(CharExpr, 64)) ||   // :;<=>?@
             (z3::uge(CharExpr, 91) && z3::ule(CharExpr, 96)) ||   // [\]^_`
             (z3::uge(CharExpr, 123) && z3::ule(CharExpr, 126));   // {|}~
  }

  // isspace - whitespace characters
  if (Mask & 0x2000) {
    Result = Result ||
             CharExpr == ' ' || CharExpr == '\t' ||
             CharExpr == '\n' || CharExpr == '\r' ||
             CharExpr == '\f' || CharExpr == '\v';
  }

  // isupper - uppercase letters
  if (Mask & 0x0100)
    Result = Result || (z3::uge(CharExpr, 'A') && z3::ule(CharExpr, 'Z'));

  // isxdigit - hexadecimal digits
  if (Mask & 0x1000) {
    Result = Result ||
             (z3::uge(CharExpr, '0') && z3::ule(CharExpr, '9')) ||
             (z3::uge(CharExpr, 'A') && z3::ule(CharExpr, 'F')) ||
             (z3::uge(CharExpr, 'a') && z3::ule(CharExpr, 'f'));
  }

  return Result;
}

void ctype__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  CType *Ct = (CType *)Msg;

  DEBUG_STR("CTYPE: id: %lu mask: 0x%lx\n", Ct->id, Ct->mask);

  State.addToFrameMap(Ct->id);

  // Get the instruction where the constraint was logged.
  //
  // For C <ctype.h> macros: an `and i16` instruction produced by the
  // __ctype_b_loc table lookup pattern.
  //
  // For C++ <cctype> functions: a direct `call i32 @isXXX(...)` instruction
  // handled by the __dfsw_ custom wrapper that emits the CTYPE message.
  Instruction *Inst = getInstructionFromID(State, Ct->id);

  std::optional<z3::expr> CharExpr;
  unsigned ResultWidth;

  if (BinaryOperator *AndInst = dyn_cast<BinaryOperator>(Inst)) {
    // C <ctype.h> path: `and i16 (load (GEP (__ctype_b_loc()), sext(c))), mask`
    // Trace directly to the character rather than calling getExprFor on the
    // AND, since the load from the untainted table has no expression.
    release_assert(AndInst->getOpcode() == Instruction::And,
                   "CTYPE AND instruction has unexpected opcode");

    Value *Loaded = AndInst->getOperand(0);
    if (isa<ZExtInst>(Loaded) || isa<SExtInst>(Loaded))
      Loaded = cast<CastInst>(Loaded)->getOperand(0);   // widened at -O0
    LoadInst *LI = dyn_cast<LoadInst>(Loaded);
    release_assert(LI, "CTYPE AND operand is not a load");

    GetElementPtrInst *GEP =
        dyn_cast<GetElementPtrInst>(LI->getPointerOperand());
    release_assert(GEP && GEP->getNumIndices() == 1,
                   "CTYPE load not from single-index GEP");

    Value *CharIndex = GEP->getOperand(1);
    if (SExtInst *SExt = dyn_cast<SExtInst>(CharIndex))
      CharIndex = SExt->getOperand(0);

    CharExpr = State.getExprFor(CharIndex, ExprType::base);
    ResultWidth = AndInst->getType()->getIntegerBitWidth();

  } else if (CallInst *CallI = dyn_cast<CallInst>(Inst)) {
    // C++ <cctype> path: `call i32 @isXXX(i32 (sext c))`
    // The character is the first argument; strip any sign-extension.
    Value *CharArg = CallI->getArgOperand(0);
    if (SExtInst *SExt = dyn_cast<SExtInst>(CharArg))
      CharArg = SExt->getOperand(0);

    CharExpr = State.getExprFor(CharArg, ExprType::base);
    ResultWidth = CallI->getType()->getIntegerBitWidth();

  } else {
    release_assert(false,
                   "CTYPE id does not refer to an AND or call instruction");
  }

  if (!CharExpr) {
    errs() << "  WARNING: No char expression\n";
    return;
  }

  CharExpr = ensureBv(State.Ctx, CharExpr);
  if (!CharExpr) {
    errs() << "  Expr is not a bitvector, skipping\n";
    return;
  }

  VERBOSE_Z3(errs() << format("\tCharacter expressions: %s\n",
                              EXPR_TO_STR((*CharExpr), "\t")));

  // Create Z3 constraint based on mask
  z3::expr CtypeConstraint =
      createCtypeConstraint(State.Ctx, *CharExpr, Ct->mask);

  VERBOSE_Z3(errs() << format("\tCtype constraint:\n\t  %s\n",
                              EXPR_TO_STR(CtypeConstraint, "\n\t  ")));

  // Create INTEGER expression for ctype return value: ite(constraint, mask, 0)
  z3::expr MaskExpr = State.Ctx.bv_val((uint64_t)Ct->mask, ResultWidth);
  z3::expr ZeroExpr = State.Ctx.bv_val(0, ResultWidth);
  z3::expr CtypeIntegerExpr = z3::ite(CtypeConstraint, MaskExpr, ZeroExpr);

  VERBOSE_Z3(errs() << format("\tCtype integer expr:\n\t  %s\n",
                              EXPR_TO_STR(CtypeIntegerExpr, "\n\t  ")));

  // Create an ExprOp with this integer expression
  ExprOp *CtypeExprOp = new ExprOp(CtypeIntegerExpr);
  State.Ops.push_back(CtypeExprOp);
  State.addToOpsMap(Inst, CtypeExprOp, ExprType::base);

  State.addToDepsMap(Inst, CtypeIntegerExpr);

  VERBOSE_STR("\tCtype expr op %p with id %lu mask 0x%lx\n",
              (void*)CtypeExprOp, Ct->id, Ct->mask);
}

static void select__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  Select *Sel = (Select *)Msg;

  DEBUG_STR("SELECT: id: %lu: true_val: %lu false_val: %lu condition: %d "
            "cond_label: %u label: %u\n",
            Sel->id, Sel->true_val, Sel->false_val, Sel->cond_val,
            Sel->cond_label, Sel->label);

  State.addToFrameMap(Sel->id);

  SelectInst *SI = cast<SelectInst>(getInstructionFromID(State, Sel->id));

  // Add concrete values to the deps map so getExprFor magically
  // works
  Value *TrueVal = SI->getTrueValue();
  Value *FalseVal = SI->getFalseValue();
  Value *CondVal = SI->getCondition();

  z3::expr TrueExpr =
      State.Ctx.bv_val((uint64_t)Sel->true_val, getWidth(TrueVal));
  State.addToDepsMap(TrueVal, TrueExpr);

  z3::expr FalseExpr =
      State.Ctx.bv_val((uint64_t)Sel->false_val, getWidth(FalseVal));
  State.addToDepsMap(FalseVal, FalseExpr);

  z3::expr CondExpr = State.Ctx.bool_val(Sel->cond_val);
  State.addToDepsMap(CondVal, CondExpr);
}

static void phinode__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  __dfsan::PHINode *PHI = (__dfsan::PHINode *)Msg;

  DEBUG_STR("PHI: id: %lu pred: %lu label: %u\n", PHI->id, PHI->pred,
            PHI->label);

  State.addToFrameMap(PHI->id);

  // A constant incoming value has no operand id.  With -dfsan-phi-implicit the
  // phi can still be tainted (by the selecting branch); the PHI_IMPLICIT
  // message that follows supplies its expression.
  if (PHI->pred == 0)
    return;

  // Two possible options here: Either the value the phi read from was in this
  // loop iteration (slash, we're not in a loop), or it was from the previous
  // loop iteration. If it was in this iteration, it must have been tainted
  // (because the phi is tainted), so we check the current iteration first

  Value *Pred = getValueFromID(State, PHI->pred);
  Value *PHIVal = getValueFromID(State, PHI->id);

  // This is kinda janky -- In theory, we should only check the previous
  // iteration if the phi node came before Pred, and should only check the
  // current iteration if the phi node came after Pred. Unfortunately 'before'
  // and 'after' are fluid concepts when it comes to phi nodes -- if the phi
  // dominates Pred, we know we should look at only the previous iteration, but
  // by definition, pred can't dominate phi (there's another path to phi), so
  // the converse doesn't hold.

  // Luckily, I'm pretty sure just trying both of them works -- if the phi is
  // tainted in a given iteration (and thus shows up here), *something* in that
  // iteration must have been tainted (which is how the phi got its taint) if
  // indeed the phi is reading from its iteration. Thus, I *think* it's safe to
  // say that if nothing shows up in the current frame, the phi happened before
  // Pred (in this iteration), and it should look at the previous iteration.
  //
  // In other words:
  // Checking first for whether phi dominates its incoming value may be faster
  // but not worth the code complexity.
  // Checking first for whether phi dominates its incoming value is not required
  // for correctness because it would only save us in very strange situations
  // that I don't think will happen with real programs. And even then it
  // wouldn't give us full correctness because it wouldn't help us with the case
  // where the phi doesn't dominate its incoming value.

  // Note that as mentioned above, it's always okay to fail on the first call to
  // getOpFor, we only use this one for the second one.
  bool FailOK = State.getExprForCanFail();

  for (ExprType Type : State.ExprTypes) {
    VERBOSE(errs() << "\tLooking at ExprType " << (int)Type << "\n");

    if (Op *Operand = getOpFor(State, Pred, Type, /* failOK = */ true)) {
      State.addToOpsMap(PHIVal, Operand, Type);
      continue;
    }

    // If Operand wasn't there, see if we have a previous iteration, and if so,
    // try that
    auto &LoopFrames = State.getStackFrame()->LoopFrames;

    require_cont(LoopFrames.size() > 0);
    // If Pred isn't an instruction, it doesn't belong to a loop, so it can't be
    // part of the previous loop iteration, so we don't need to try this
    require_cont(isa<Instruction>(Pred));
    Instruction *PhiNode = getInstructionFromID(State, PHI->id);
    LoopInfo &LI = State.getAnalysisInfo(PhiNode->getFunction())->LI;
    Loop *L = LI.getLoopFor(cast<Instruction>(Pred)->getParent());
    // If Pred doesn't belong to a loop... (see previous comment)
    require_cont(L);
    LoopFrameInfoPtr CurrentFrame = LoopFrames.back();
    if (UNLIKELY(State.getFrameFor(Pred) != CurrentFrame.get())) {
      FATAL_ERR(
          "Found a case where a phi reading from the previous iteration "
          "of a loop is not in the loop's header -- there is another "
          "sub-loop between this phi and the start of its loop. See the dumped "
          "loop and function below. If this fails, the fix is in commit "
          "80a9f991ccb8028c6f8a4e31b93c5ff75efc911e. This was reverted in "
          "d85cc0ebd43ffda44984150289d62084c2c4c7f8. In order to re-apply it, "
          "simply remove the reversion");
      errs() << "Message number: " << MessageCount << "\n";
      errs() << "Loop: " << *L << "\n\n\n";
      errs() << "Function:\n"
             << *cast<Instruction>(Pred)->getFunction() << "\n";
      exit(EXIT_FAILURE);
    }

    require_cont(CurrentFrame->LastIteration);
    LoopFrames.pop_back();
    LoopFrames.push_back(CurrentFrame->LastIteration);

    Op *Operand = getOpFor(State, Pred, Type, FailOK);

    // Restore our previous state
    LoopFrames.pop_back();
    LoopFrames.push_back(CurrentFrame);

    if (Operand) {
      State.addToOpsMap(PHIVal, Operand, Type);
    }
  }
}

// -dfsan-phi-implicit: a phi took constant `value` on the edge chosen by
// conditional branch `branch_id` going `cond_val`.  Express the phi as
// ite(cond, c_taken, c_other) so a later branch on it can be solved as if the
// selecting check were written there.  c_other is the complement for i1, the
// other constant when the phi has exactly two distinct constant incomings,
// otherwise a fresh symbol.
static void phi_implicit__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  PhiImplicit *PI = (PhiImplicit *)Msg;

  DEBUG_STR("PHI_IMPLICIT: id: %lu branch: %lu value: %lu cond: %d label: %u\n",
            PI->id, PI->branch_id, PI->value, PI->cond_val, PI->label);

  Instruction *PhiInst = getInstructionFromID(State, PI->id);
  Instruction *BrInst = getInstructionFromID(State, PI->branch_id);
  llvm::PHINode *Phi = dyn_cast_or_null<llvm::PHINode>(PhiInst);
  BranchInst *BI = dyn_cast_or_null<BranchInst>(BrInst);
  if (!Phi || !BI || !BI->isConditional() || !Phi->getType()->isIntegerTy())
    return;

  std::optional<z3::expr> CondExpr = ensureBool(
      State.Ctx, State.getExprFor(BI->getCondition(), ExprType::base));
  if (!CondExpr) {
    DEBUG_RAW("\tNo expression for the selecting branch condition\n");
    return;
  }

  unsigned W = Phi->getType()->getIntegerBitWidth();
  uint64_t Taken = PI->value;
  std::optional<uint64_t> Other;
  if (W == 1) {
    Other = Taken ? 0 : 1;
  } else {
    std::vector<uint64_t> Consts;
    for (unsigned I = 0, N = Phi->getNumIncomingValues(); I != N; ++I)
      if (ConstantInt *CI = dyn_cast<ConstantInt>(Phi->getIncomingValue(I))) {
        uint64_t V = CI->getValue().getLimitedValue();
        if (std::find(Consts.begin(), Consts.end(), V) == Consts.end())
          Consts.push_back(V);
      }
    if (Consts.size() == 2)
      Other = (Consts[0] == Taken) ? Consts[1] : Consts[0];
  }

  z3::expr TakenE = State.Ctx.bv_val(Taken, W);
  z3::expr OtherE = Other
      ? State.Ctx.bv_val(*Other, W)
      : State.Ctx.bv_const(("phi_impl_" + std::to_string(PI->id)).c_str(), W);
  z3::expr Cond = PI->cond_val ? *CondExpr : !*CondExpr;
  z3::expr E = z3::ite(Cond, TakenE, OtherE);

  VERBOSE_Z3(errs() << format("\tPhi implicit expr:\n\t  %s\n",
                              EXPR_TO_STR(E, "\n\t  ")));

  ExprOp *TheOp = new ExprOp(E);
  State.Ops.push_back(TheOp);
  State.addToOpsMap(PhiInst, TheOp, ExprType::base);
  State.addToDepsMap(PhiInst, E);
}

// -dfsan-store-implicit: mirror of collectControllingBranches in
// DFSanFunction.inc.  Walks up from the store's block and returns the set of
// SW's successors through which the walk reached SW (empty if it never does).
static BasicBlock *implicitForwardingMergeRoot(BasicBlock *Cur,
                                               std::vector<BasicBlock *> &Below) {
  BasicBlock *Ctrl = nullptr;
  std::vector<BasicBlock *> Work(pred_begin(Cur), pred_end(Cur));
  llvm::SmallPtrSet<BasicBlock *, 32> Seen;
  while (!Work.empty()) {
    BasicBlock *P = Work.back();
    Work.pop_back();
    if (!Seen.insert(P).second)
      continue;
    if (Seen.size() > 32)
      return nullptr;
    BranchInst *PB = dyn_cast<BranchInst>(P->getTerminator());
    if (!PB || PB->isConditional())
      return nullptr;
    BasicBlock *PP = P->getSinglePredecessor();
    if (PP && isa<SwitchInst>(PP->getTerminator())) {
      if (Ctrl && PP != Ctrl)
        return nullptr;
      Ctrl = PP;
      Below.push_back(P);
      continue;
    }
    if (pred_empty(P))
      return nullptr;
    Work.insert(Work.end(), pred_begin(P), pred_end(P));
  }
  return Ctrl;
}

static std::vector<BasicBlock *> implicitStoreBelowSet(BasicBlock *StoreBB,
                                                       SwitchInst *SW) {
  BasicBlock *Cur = StoreBB;
  for (int Depth = 0; Depth < 8; ++Depth) {
    std::vector<BasicBlock *> BelowSet;
    BasicBlock *Ctrl = nullptr;
    if (BasicBlock *P = Cur->getSinglePredecessor()) {
      BelowSet.push_back(Cur);
      Ctrl = P;
    } else {
      Ctrl = implicitForwardingMergeRoot(Cur, BelowSet);
      if (!Ctrl)
        return {};
    }
    if (Ctrl == SW->getParent())
      return BelowSet;
    Instruction *T = Ctrl->getTerminator();
    if (!isa<BranchInst>(T) && !isa<SwitchInst>(T))
      return {};
    Cur = Ctrl;
  }
  return {};
}

// Conjunction of the selecting terminators' conditions (branch_ids, nearest
// first) in the directions of CondVals that lead to BelowBB.  A terminator
// without an expression held concretely and is dropped.  Shared by the store
// and argument implicit-flow handlers.
static std::optional<z3::expr>
implicitSelectingCond(SymState &State, BasicBlock *BelowBB,
                      const u64 BranchIDs[4], u8 CondVals) {
  std::optional<z3::expr> Cond;
  for (unsigned K = 0; K < 4; ++K) {
    if (!BranchIDs[K])
      continue;
    Instruction *Term = getInstructionFromID(State, BranchIDs[K]);
    std::optional<z3::expr> Dir;
    if (BranchInst *BI = dyn_cast_or_null<BranchInst>(Term)) {
      if (!BI->isConditional())
        continue;
      std::optional<z3::expr> C = ensureBool(
          State.Ctx, State.getExprFor(BI->getCondition(), ExprType::base,
                                      /*FailOK=*/true));
      if (C)
        Dir = (CondVals >> K) & 1 ? *C : !*C;
    } else if (SwitchInst *SW = dyn_cast_or_null<SwitchInst>(Term)) {
      // Which successors of the switch lead to the store.
      std::vector<BasicBlock *> Below =
          implicitStoreBelowSet(BelowBB, SW);
      auto InBelow = [&](BasicBlock *B) {
        return std::find(Below.begin(), Below.end(), B) != Below.end();
      };
      std::optional<z3::expr> V = ensureBv(
          State.Ctx, State.getExprFor(SW->getCondition(), ExprType::base,
                                      /*FailOK=*/true));
      if (!Below.empty() && V && V->is_bv()) {
        unsigned VW = V->get_sort().bv_size();
        bool IsDefault = InBelow(SW->getDefaultDest());
        for (auto &Case : SW->cases()) {
          const APInt &CV = Case.getCaseValue()->getValue();
          if (CV.getBitWidth() != VW)
            continue;
          z3::expr Eq = *V == State.Ctx.bv_val(CV.getZExtValue(), VW);
          if (IsDefault)
            Dir = Dir ? (*Dir && !Eq) : !Eq;
          else if (InBelow(Case.getCaseSuccessor()))
            Dir = Dir ? (*Dir || Eq) : Eq;
        }
      }
    } else {
      continue;
    }
    if (!Dir) {
      DEBUG_STR("\tNo expression for selecting branch %lu, treating as "
                "concrete\n", BranchIDs[K]);
      continue;
    }
    Cond = Cond ? (*Cond && *Dir) : *Dir;
  }
  return Cond;
}

// -dfsan-store-implicit: constant `value` was stored to [addr, addr+size)
// on a path selected by conditional branches branch_ids[] (nearest first)
// going the directions in cond_vals.  Express the location as
// ite(and(conds), value, old) where old is the memory map's expression for
// the bytes being overwritten (or their concrete old value), and stash it for
// the STORE message that follows.  A branch without an expression held
// concretely and is dropped from the conjunction.
static void store_implicit__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  StoreImplicit *SI = (StoreImplicit *)Msg;

  DEBUG_STR("STORE_IMPLICIT: id: %lu addr: %#lx value: %lu old: %lu size: %u "
            "branches: %lu %lu %lu %lu dirs: %#x label: %u\n",
            SI->id, SI->addr, SI->value, SI->old_value, SI->size,
            SI->branch_ids[0], SI->branch_ids[1], SI->branch_ids[2],
            SI->branch_ids[3], SI->cond_vals, SI->label);

  if (SI->size == 0 || SI->size > 8)
    return;
  unsigned W = SI->size * 8;

  StoreInst *StInst =
      dyn_cast_or_null<StoreInst>(getInstructionFromID(State, SI->id));
  if (!StInst)
    return;

  u64 BranchIDs[4];
  memcpy(BranchIDs, SI->branch_ids, sizeof(BranchIDs));
  std::optional<z3::expr> Cond = implicitSelectingCond(
      State, StInst->getParent(), BranchIDs, SI->cond_vals);
  if (!Cond) {
    DEBUG_RAW("\tNo selecting branch has an expression; store stays "
              "concrete\n");
    return;
  }

  z3::expr NewE = State.Ctx.bv_val((uint64_t)SI->value, W);
  z3::expr OldE = State.Ctx.bv_val((uint64_t)SI->old_value, W);
  uint64_t OldConcrete = SI->old_value;
  LoadOp *Old = memorySrcOperation(State, SI->addr, SI->size, false, nullptr,
                                   ExprType::base, OldConcrete);
  if (Old) {
    if (Old->Memory.size()) {
      std::optional<z3::expr> OldSym = getLoadExpr(State, Old);
      if (OldSym && OldSym->is_bv() && OldSym->get_sort().bv_size() == W)
        OldE = *OldSym;
    }
    delete Old;
  }

  z3::expr E = z3::ite(*Cond, NewE, OldE);
  VERBOSE_Z3(errs() << format("\tStore implicit expr:\n\t  %s\n",
                              EXPR_TO_STR(E, "\n\t  ")));

  ExprOp *TheOp = new ExprOp(E);
  State.Ops.push_back(TheOp);
  State.PendingImplicitStores[SI->id] = TheOp;
}

// -dfsan-arg-implicit: constant `value` is passed as argument arg_num of the
// call on a path selected by branch_ids[] going the directions in cond_vals.
// Express the parameter as ite(and(conds), value, other) where other is the
// constant the other call sites pass (or a fresh variable when there are
// several), and stash it for the callee's ARGUMENT message.
static void arg_implicit__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  ArgImplicit *AI = (ArgImplicit *)Msg;

  DEBUG_STR("ARG_IMPLICIT: id: %lu arg: %u value: %lu other: %lu n_other: %u "
            "size: %u branches: %lu %lu %lu %lu dirs: %#x label: %u\n",
            AI->id, AI->arg_num, AI->value, AI->other_value, AI->n_other,
            AI->size, AI->branch_ids[0], AI->branch_ids[1], AI->branch_ids[2],
            AI->branch_ids[3], AI->cond_vals, AI->label);

  if (AI->size == 0 || AI->size > 8)
    return;
  unsigned W = AI->size * 8;

  CallBase *CB = dyn_cast_or_null<CallBase>(getInstructionFromID(State, AI->id));
  if (!CB)
    return;

  u64 BranchIDs[4];
  memcpy(BranchIDs, AI->branch_ids, sizeof(BranchIDs));
  std::optional<z3::expr> Cond = implicitSelectingCond(
      State, CB->getParent(), BranchIDs, AI->cond_vals);
  if (!Cond) {
    DEBUG_RAW("\tNo selecting branch has an expression; argument stays "
              "concrete\n");
    return;
  }

  z3::expr NewE = State.Ctx.bv_val((uint64_t)AI->value, W);
  z3::expr OtherE =
      AI->n_other == 1
          ? State.Ctx.bv_val((uint64_t)AI->other_value, W)
          : State.Ctx.bv_const(("arg_impl_" + std::to_string(AI->id) + "_" +
                                std::to_string(AI->arg_num)).c_str(), W);
  z3::expr E = z3::ite(*Cond, NewE, OtherE);
  VERBOSE_Z3(errs() << format("\tArg implicit expr:\n\t  %s\n",
                              EXPR_TO_STR(E, "\n\t  ")));

  std::pair<uint64_t, unsigned> Key((uint64_t)AI->id, (unsigned)AI->arg_num);
  auto Old = State.PendingImplicitArgs.find(Key);
  if (Old != State.PendingImplicitArgs.end())
    State.PendingImplicitArgs.erase(Old);
  ExprOp *TheOp = new ExprOp(E);
  State.Ops.push_back(TheOp);
  State.PendingImplicitArgs[Key] = std::make_pair(TheOp, CB);
}

static void input__process(State &StateIn, void *msg) {
  SymState &State = (SymState &) StateIn;
  Input *I = (Input *) msg;

  DEBUG_STR("INPUT: offset: %ld size: %ld dest: %#lx label: %u\n",
            I->offset, I->size, I->dest_addr, I->label);

  InputOp *op = new InputOp(I->offset);

  // Input functions don't generate taint on their return value so there's no
  // need to add them to the OpsMap
  State.Ops.push_back(op);
  markMemory(State, op, I->dest_addr, I->size, ExprType::base);
}

static void input_fn__process(State &StateIn, void *msg) {
  SymState &State = (SymState &) StateIn;
  InputFnInfo *I = (InputFnInfo *) msg;

  LLVM_DEBUG({
    errs() << format(
        "INPUT_FN: id: %lu size_arg_num: %u size: %lu dest_arg_num: %u "
        "dest_addr: %p size_label: %u dest_label: %u\n",
        I->id, I->size_arg_num, I->size, I->dest_arg_num, I->dest_addr,
                     I->size_label, I->dest_label);
    if (I->frames) {
      errs() << "\tStack trace:\n";
      for (u32 i = 0; i < I->num_frames; ++i) {
        errs() << format("\t\t%s\n", I->frames[i]);
      }
    } else {
      errs() << "\tNo stack trace\n";
    }
  });

  require_void(wantInputSinks());

  Instruction *Call = getInstructionFromID(State, I->id);

  Value *Size = Call->getOperand(I->size_arg_num);
  z3::expr SizeExpr = State.getSymbolicOrConcreteBaseExprFor(
      Size, I->size_label, I->size, 64, "size input parameter");
  Value *Dest = Call->getOperand(I->dest_arg_num);
  z3::expr DestExpr = State.getSymbolicOrConcreteBaseExprFor(
      Dest, I->dest_label, I->dest_addr, 64,
      "destination input parameter");

  const BufferOp *Buffer = State.findBuffer(I->dest_addr);
  if (!Buffer) {
    errs() << format(
        "WARNING: Couldn't find buffer for input sink destination %p, "
        "not creating sink\n",
        I->dest_addr);
    return;
  }

  SinkInput *TheSink = new SinkInput(I->id, State.CurrBranches,
                                     SizeExpr, I->size,
                                     DestExpr, I->dest_addr,
                                     Buffer, I->num_frames, I->frames);
  State.Sinks.push_back(TheSink);

  DEBUG_STR("\tCreated new input sink: %p\n", (void*)TheSink);
  DEBUG_STR("\tInput Sink has %lu branches\n", TheSink->Branches.size());

  if (!wantDataSinks()) {
    return;
  }
  std::vector<SinkData::TaintedData> TaintedBytes;

  // We know the memory was just tainted by the Input message so this is very
  // straightforward.
  for (uint64_t Idx = 0; Idx < I->size; Idx++) {
    const MemWrite &M = State.Memory[I->dest_addr + Idx].at(ExprType::base);
    std::optional<z3::expr> Expr = getExprForByte(State, M);
    TaintedBytes.emplace_back(Idx, *Expr);
  }
  // We don't use addDataSink because a) we have a stacktrace
  // b) it'd be more work than it's worth
  SinkData *TheDataSink = new SinkData(I->id, State.CurrBranches,
                                       TaintedBytes, I->dest_addr,
                                       I->num_frames, I->frames);
  State.Sinks.push_back(TheDataSink);

  DEBUG_STR("\tCreated new data sink: %p\n", (void *) TheDataSink);
  DEBUG_STR("\tData Sink has %lu branches\n", TheDataSink->Branches.size());
}

static void output__process(State &StateIn, void *msg) {
  OutputInfo *O = (OutputInfo *) msg;
  DEBUG_STR("OUTPUT: id: %ld src: %ld size: %#lx\n",
            O->id, O->src, O->count);

  // We represent output data that's being leaked as a data sink. This means
  // that if you're intereseted in information leak then you
  // need to pass -overRead -data. We keep these separate because an over read
  // without data flowing into an output function is still interesting:
  // you could set the read length to be so large that it reads outside the
  // process' virtual memory causing a crash. This is quite common in practice
  // and most of the memory over read CVEs refer to this kind of situation.
  require_void(wantDataSinks());

  SymState &State = (SymState &) StateIn;

  uint64_t Src = O->src;
  uint64_t Size = O->count;
  CallInst *Inst = cast<CallInst>(getInstructionFromID(State, O->id));

  std::vector<SinkData::TaintedData> TaintedBytes;

  uint64_t Unmodelled = 0;
  for (uint64_t I = 0; I < Size; I++) {
    // The runtime mask is ground truth; the memory map may hold stale bytes.
    if (O->mask && !O->mask[I])
      continue;
    if (!State.Memory.count(Src + I)) {
      Unmodelled += O->mask != nullptr;
      continue;
    }

    const MemWrites &Ms =  State.Memory[Src + I];
    // Output bytes fall back to base taint when memtransfer is off.
    ExprType T = Ms.count(ExprType::memtransfer) ? ExprType::memtransfer
                                                 : ExprType::base;
    require_cont(Ms.count(T));
    const MemWrite &Byte = Ms.at(T);
    std::optional<z3::expr> Expr = getExprForByte(State, Byte);

    release_assert(
        Expr,
        format("Couldn't get expression for tainted byte %lu. "
               "Offset %lu Op %p\n",
               I, Byte.Offset, (void *)Byte.SrcOp));

    TaintedBytes.emplace_back(I, *Expr);
  }
  if (Unmodelled)
    DEBUG_STR("\t%lu tainted output bytes without an expression\n", Unmodelled);
  addDataSink(State, TaintedBytes, Src, Inst, Size);
}

static void alloc__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  Alloc *AllocMsg = (Alloc *) Msg;
  DEBUG_STR("ALLOC: id: %lu, address: %#lx\n", AllocMsg->id, AllocMsg->addr);

  const Module *M = nullptr;
  Type *AllocType = nullptr;
  Value *AllocVal = getValueFromID(State, AllocMsg->id);

  std::function<void(SymState &, std::unique_ptr<BufferOp>)> addBuffer;

  if (AllocaInst *A = dyn_cast<AllocaInst>(AllocVal)) {
    State.addToFrameMap(AllocMsg->id);

    M = A->getModule();
    addBuffer = [](SymState &State, std::unique_ptr<BufferOp> Op) {
      State.addScopedAlloc(std::move(Op));
    };
    AllocType = A->getAllocatedType();
  } else if (GlobalVariable *G = dyn_cast<GlobalVariable>(AllocVal)) {
    M = G->getParent();
    addBuffer = [](SymState &State, std::unique_ptr<BufferOp> Op) {
      State.addModuleAlloc(std::move(Op));
    };
    AllocType = G->getValueType();

    // Also add this global to the globals map for the current module.
    z3::expr Expr = State.Ctx.bv_val((uint64_t)AllocMsg->addr, 64);
    State.addGlobalExpr(G, Expr);
  } else {
    errs() << "FATAL: Unknown kind of value for alloc message: "
           << *AllocVal << "\n";
    exit(EXIT_FAILURE);
  }

  // paranoia
  assert(M && "Don't have a module object");
  assert(AllocType && "Don't have an alloc type");

  const DataLayout &DL = M->getDataLayout();

  // If we allocated a struct, we need to keep drilling down into its sub-fields
  // until we find all arrays.
  // XXX: Handle arrays-of-structs-of-arrays allocations
  std::function<void(Type *, uint64_t, u64)> addArrays;
  addArrays = [&State, &DL, &addArrays, &addBuffer](
      Type *T, uint64_t ID, u64 Address) {
    if (isa<ArrayType>(T)) {
      u64 ArraySize = DL.getTypeAllocSize(T);
      z3::expr Expr = State.Ctx.bv_val((uint64_t)ArraySize, 64);
      addBuffer(State,
                std::make_unique<BufferOp>(ID, Expr, ArraySize, Address));
    } else if (StructType *ST = dyn_cast<StructType>(T)) {
      for (unsigned i = 0; i < ST->getNumElements(); ++i) {
        const StructLayout *SL = DL.getStructLayout(ST);
        addArrays(ST->getElementType(i), ID, Address + SL->getElementOffset(i));
      }
    }
  };

  addArrays(AllocType, AllocMsg->id, AllocMsg->addr);
}

static void dyn_alloc__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  DynAlloc *AllocMsg = (DynAlloc *) Msg;
  DEBUG_STR("DYN_ALLOC: id: %lu, address: %#lx, size: %#lx\n",
            AllocMsg->id, AllocMsg->addr, AllocMsg->size);

  AllocaInst *A = cast<AllocaInst>(getValueFromID(State, AllocMsg->id));
  release_assert(A->getNumOperands() == 1,
                 "Got dynamic alloc with num_operands != 1. This shouldn't be "
                 "possible in C, although llvm supports other possibilities "
                 << *A << "\n");

  if (!A->getAllocatedType()->isIntegerTy() ||
      cast<IntegerType>(A->getAllocatedType())->getBitWidth() != 8) {
    DEBUG_FIXME(errs()
                << "Got dynamic alloc for something other than i8. "
                << "This is possible in C99, but we don't support it yet, "
                << "So ignoring this buffer: " << *A << "\n");
    return;
  }

  Value *Size = A->getOperand(0);
  z3::expr Expr =
      State.Ctx.bv_val((uint64_t)AllocMsg->size, getWidth(Size));

  State.addScopedAlloc(std::unique_ptr<BufferOp>(
      new BufferOp(AllocMsg->id, Expr, AllocMsg->size, AllocMsg->addr)));
}

static void realloc__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  Realloc *AllocMsg = (Realloc *) Msg;
  DEBUG_STR("REALLOC: id: %lu, size: %lu, ret_ptr: %#lx, src_ptr: %#lx\n",
            AllocMsg->id, AllocMsg->size,
            AllocMsg->ret_ptr, AllocMsg->old_ptr);
  release_assert(AllocMsg->size > 0, "We don't handle zero-size reallocs");

  require_void_msg(AllocMsg->ret_ptr,
                   "\tRealloc call failed, so no state changed");
  z3::expr Expr = State.Ctx.bv_val((uint64_t)AllocMsg->size, 64);
  BufferOp *Buffer =
      const_cast<BufferOp *>(State.findBuffer(AllocMsg->old_ptr));

  release_assert(Buffer,
                 "Realloc-ing a buffer which we didn't originally log. "
                 "There's probably some exotic memory allocation function "
                 "that we don't support");

  u64 OldSize = Buffer->Size;

  Buffer->Size = AllocMsg->size;
  Buffer->Address = AllocMsg->ret_ptr;
  Buffer->Expr = Expr;

  // Strings move with the buffer; one a shrink cuts off is dropped.
  llvm::SmallVector<StringExpr *, 1> Kept;
  for (StringExpr *S : Buffer->Strings) {
    u64 Off = S->Addr - AllocMsg->old_ptr;
    if (Off < OldSize && Off + S->Len < AllocMsg->size) {
      S->Addr = AllocMsg->ret_ptr + Off;
      Kept.push_back(S);
    } else {
      delete S;
    }
  }
  Buffer->Strings = std::move(Kept);

  // Change the range this buffer is associated with
  State.removeMappedMemory(AllocMsg->old_ptr);
  State.addMappedMemory(Buffer);

  require_void_msg(AllocMsg->ret_ptr != AllocMsg->old_ptr,
                   "\tRealloc didn't move buffer, no copy necessary")

  uint64_t CopiedSize = std::min(AllocMsg->size, OldSize);
  copyMemory(State, AllocMsg->old_ptr, AllocMsg->ret_ptr, CopiedSize);
}

static void malloc__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  MallocInfo *MallocMsg = (MallocInfo *) Msg;
  LLVM_DEBUG({
    errs() << format("MALLOC: id: %lu size: %lu address: %p label: %u\n",
                     MallocMsg->id, MallocMsg->size,
                     MallocMsg->address, MallocMsg->label);
    if (MallocMsg->frames) {
      errs() << "\tStack trace:\n";
      for (u32 i = 0; i < MallocMsg->num_frames; ++i) {
        errs() << format("\t\t%s\n", MallocMsg->frames[i]);
      }
    } else {
      errs() << "\tNo stack trace\n";
    }
  });

  State.addToFrameMap(MallocMsg->id);

  if (!MallocMsg->label) {
    z3::expr Expr = State.Ctx.bv_val((uint64_t) MallocMsg->size, 64);
    BufferOp *Buffer = new BufferOp(MallocMsg->id, Expr,
                                    MallocMsg->size, MallocMsg->address);
    State.Ops.push_back(Buffer);
    State.addMappedMemory(Buffer);
    return;
  }

  Instruction *Malloc = getInstructionFromID(State, MallocMsg->id);
  Value *SizeVal = Malloc->getOperand(MallocMsg->size_arg_num);
  std::optional<z3::expr> Expr = State.getExprFor(SizeVal, ExprType::base);
  if (!Expr) {
    release_assert(State.wasMemtransferTainted(SizeVal),
                   format("Failed to find expr for malloc %lu at %s\n",
                          MallocMsg->id,
                          MallocMsg->frames ? MallocMsg->frames[0] : "<?>"));
    DEBUG_RAW("Skipping memtransfer-tainted malloc");
    return;
  }


  if (!exprContainsVar(*Expr)) {
    errs() << "WARNING: Found expr without variable for malloc'\n'";
    errs() << Expr->to_string() << "\n";
  }

  BufferOp *Buffer = new BufferOp(MallocMsg->id, *Expr,
                                  MallocMsg->size, MallocMsg->address);
  State.Ops.push_back(Buffer);
  State.addMappedMemory(Buffer);

  if (!wantMallocs()) {
    return;
  }

  SinkMalloc *TheSink =
      new SinkMalloc(MallocMsg->id, State.CurrBranches, Buffer,
                     MallocMsg->num_frames, MallocMsg->frames);
  State.Sinks.push_back(TheSink);

  assert(State.CurrBranches.empty() && "std::swap doesn't do what we think");
  VERBOSE_STR("\tMalloc sink has %lu branches\n", TheSink->Branches.size());
}

static void calloc__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  CallocInfo *CallocMsg = (CallocInfo *) Msg;
  LLVM_DEBUG({
    errs() << format("CALLOC: id: %lu, nmemb: %lu size: %lu "
                     "address: %p nmemb label: %u size label: %u\n",
                     CallocMsg->id, CallocMsg->nmemb, CallocMsg->size,
                     CallocMsg->address,
                     CallocMsg->nmemb_label, CallocMsg->size_label);
    if (CallocMsg->frames) {
      errs() << "\tStack trace:\n";
      for (u32 i = 0; i < CallocMsg->num_frames; ++i) {
        errs() << format("\t\t%s\n", CallocMsg->frames[i]);
      }
    } else {
      errs() << "\tNo stack trace\n";
    }
  });

  State.addToFrameMap(CallocMsg->id);
  if (!CallocMsg->nmemb_label && !CallocMsg->size_label) {
    u64 Size = CallocMsg->size * CallocMsg->nmemb;
    z3::expr Expr = State.Ctx.bv_val((uint64_t) Size, 64);
    BufferOp *Buffer = new BufferOp(CallocMsg->id, Expr,
                                    Size, CallocMsg->address);
    State.Ops.push_back(Buffer);
    State.addMappedMemory(Buffer);
    return;
  }

  Instruction *Calloc = cast<Instruction>(getValueFromID(State, CallocMsg->id));

  Value *NmembVal = Calloc->getOperand(CallocMsg->nmemb_arg_num);
  Value *SizeVal = Calloc->getOperand(CallocMsg->size_arg_num);

  z3::expr NmembExpr = State.getSymbolicOrConcreteBaseExprFor(
      NmembVal, CallocMsg->nmemb_label, CallocMsg->nmemb,
      getWidth(NmembVal), "calloc nmemb parameter");

  z3::expr SizeExpr = State.getSymbolicOrConcreteBaseExprFor(
      SizeVal, CallocMsg->size_label, CallocMsg->size, getWidth(SizeVal),
      "calloc size parameter");

  z3::expr Expr = NmembExpr * SizeExpr;

  size_t Size = CallocMsg->nmemb * CallocMsg->size;

  BufferOp *Buffer =
      new BufferOp(CallocMsg->id, Expr, Size, CallocMsg->address);
  State.Ops.push_back(Buffer);
  State.addMappedMemory(Buffer);

  if (!wantMallocs()) {
    return;
  }
  SinkMalloc *TheSink =
      new SinkMalloc(CallocMsg->id, State.CurrBranches, Buffer,
                     CallocMsg->num_frames, CallocMsg->frames);
  State.Sinks.push_back(TheSink);

  assert(State.CurrBranches.empty() && "std::swap doesn't do what we think");
  VERBOSE_STR("\tCalloc sink has %lu branches\n", TheSink->Branches.size());
}

static void free__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  Free *Fr = (Free *)Msg;

  DEBUG_STR("FREE: %#lx\n", Fr->address);

  State.removeMappedMemory(Fr->address);
}

static void argument__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  __dfsan::Argument *Arg = (__dfsan::Argument *) Msg;
  DEBUG_STR(
      "ARGUMENT: id: %lu num: %lu, FnID: %u, runtimeID %lu, "
      "runtime value %lu\n",
      Arg->id, (Arg->id & ID_ARG_NUM_MASK), (Arg->id & ID_FNID_MASK) >> 8,
      Arg->runtime_id, Arg->value);

  State.addToFrameMap(Arg->id);

  llvm::Argument *LlvmArg = getArgumentFromID(State, Arg->id);

  // Untainted arguments are logged so their concrete values are available
  // (e.g. loop bounds derived from a concrete function parameter).
  if (!Arg->runtime_id) {
    z3::expr ConcreteExpr =
        State.Ctx.bv_val((uint64_t)Arg->value, getWidth(LlvmArg));
    State.addToDepsMap(LlvmArg, ConcreteExpr);
    VERBOSE(errs() << "\tUntainted argument, using concrete value "
                   << Arg->value << "\n");
    return;
  }

  // -dfsan-arg-implicit: the caller passed a constant whose label comes from
  // the branches selecting the call site; runtime_id is the call's id and
  // the ite was built by arg_implicit__process.
  if ((Arg->runtime_id & ID_TYPE_MASK) == (uint64_t)IDType::ID_INST) {
    std::pair<uint64_t, unsigned> Key((uint64_t)Arg->runtime_id,
                                      (unsigned)(Arg->id & ID_ARG_NUM_MASK));
    auto Pending = State.PendingImplicitArgs.find(Key);
    if (Pending != State.PendingImplicitArgs.end()) {
      llvm::Function *Callee = Pending->second.second->getCalledFunction();
      if (Callee && Callee->getName() == LlvmArg->getParent()->getName()) {
        VERBOSE_Z3(errs() << "\tImplicit argument expression from call "
                          << Arg->runtime_id << "\n");
        State.addToOpsMap(LlvmArg, Pending->second.first, ExprType::base);
        State.PendingImplicitArgs.erase(Pending);
        return;
      }
    }
    // A carried argument whose selecting branches had no expression: the
    // call itself is not the operand, use the concrete value.
    if (CallBase *CB =
            dyn_cast_or_null<CallBase>(getInstructionFromID(State, Arg->runtime_id))) {
      llvm::Function *Callee = CB->getCalledFunction();
      unsigned N = Arg->id & ID_ARG_NUM_MASK;
      if (Callee && Callee->getName() == LlvmArg->getParent()->getName() &&
          N < CB->arg_size() && isa<Constant>(CB->getArgOperand(N))) {
        z3::expr ConcreteExpr =
            State.Ctx.bv_val((uint64_t)Arg->value, getWidth(LlvmArg));
        State.addToDepsMap(LlvmArg, ConcreteExpr);
        VERBOSE(errs() << "\tImplicit argument without expression, using "
                          "concrete value " << Arg->value << "\n");
        return;
      }
    }
  }

  // Thread-entry trampolines (std::thread::_State_impl, pthread start
  // routines…) appear in the trace with only their own frame on the stack.
  // Their args were set up by the spawning thread, which lives in a different
  // FrameStack the parser doesn't see from here. Popping would walk off the
  // bottom, so fall back to the concrete value the same way an untainted arg
  // would. Any other numFrames==1 case still hits the assert below.
  if (State.atThreadEntry()) {
    WARN(errs() << "\tThread-entry argument at message " << MessageCount
                << "; using concrete value\n");
    z3::expr ConcreteExpr =
        State.Ctx.bv_val((uint64_t)Arg->value, getWidth(LlvmArg));
    State.addToDepsMap(LlvmArg, ConcreteExpr);
    return;
  }

  VERBOSE_LOOPS(State.peekFrames());

  bool FoundArg = false;

  for (ExprType Type : State.ExprTypes) {
    // Save the current frame, and set the previous frame as active
    auto CurrentFrame = State.popFrame();

    // Visit the value from the previous frame. Failure is expected: DFSan can
    // propagate taint through operations the parser doesn't model (alloca
    // addresses, pointer-ish iterator loads, FP, etc.), in which case there is
    // no symbolic expression and we fall through to the concrete-value path
    // below. Pass FailOK=true so those expected misses don't generate warnings.
    Value *V = getValueFromID(State, Arg->runtime_id);
    std::optional<z3::expr> Expr = State.getExprFor(V, Type, /*FailOK=*/true);

    // Restore the current frame
    State.pushFrame(std::move(CurrentFrame));

    require_cont(Expr);

    FoundArg = true;

    VERBOSE_Z3(errs() << "\tGot Argument Expression "
                      << Expr->to_string() << "\n");
    ExprOp *TheOp = new ExprOp(*Expr);
    State.Ops.push_back(TheOp);
    State.addToOpsMap(LlvmArg, TheOp, Type);
  }

  // FP arguments propagate taint via DFSan shadows but cannot be tracked
  // symbolically (sitofp, uitofp, etc. are not modeled). Skip rather than
  // assert so analysis can continue for the non-FP parts of the program.
  if (!FoundArg && LlvmArg->getType()->isFloatingPointTy()) {
    errs() << "\tSkipping tainted FP argument — no symbolic expression\n";
    return;
  }

  if (!FoundArg) {
    VERBOSE(errs()
            << "\tCouldn't get expression for arg, using concrete value\n");
    z3::expr ConcreteExpr =
        State.Ctx.bv_val((uint64_t)Arg->value, getWidth(LlvmArg));
    State.addToDepsMap(LlvmArg, ConcreteExpr);
  }

  VERBOSE_LOOPS(State.peekFrames());
}

// XXX: Should probably cache these along with everything else to speed up
// parsing, but probably better to do this later
// Adds binOp dependencies to the DepsMap
static void binary__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  Binary *Bin = (Binary *) Msg;
  DEBUG_STR("BINARY: id: %lu, value1: %lu, value2: %lu\n",
                     Bin->id, Bin->val1, Bin->val2);
  State.addToFrameMap(Bin->id);

  Instruction *I = getInstructionFromID(State, Bin->id);

  z3::expr Expr =
      State.Ctx.bv_val((uint64_t)Bin->val1, getWidth(I->getOperand(0)));
  State.addToDepsMap(I->getOperand(0), Expr);

  Expr = State.Ctx.bv_val((uint64_t) Bin->val2, getWidth(I->getOperand(1)));
  State.addToDepsMap(I->getOperand(1), Expr);
}

// XXX: Should probably cache these along with everything else to speed up
// parsing, but probably better to do this later
// Adds GEP dependencies to the DepsMap
static void gep__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;

  GepInfo *GEP = (GepInfo *)Msg;

  LLVM_DEBUG(
    errs() << format("GEP: id: %lu, label: %lu, num_var_ops: %u\n",
                     GEP->id, GEP->label, GEP->num_var_ops);
    for (u32 i = 0; i < GEP->num_var_ops; ++i) {
      errs() << format("\tidx %u: %lu\n", i, GEP->op_values[i]);
    });

  State.addToFrameMap(GEP->id);

  Instruction *I = getInstructionFromID(State, GEP->id);
  unsigned varIdxsHit = 0;
  for (auto &Op_i : I->operands()) {
    Value *Op = Op_i.get();
    if (isa<Constant>(Op)) {
      continue;
    }

    assert(varIdxsHit < GEP->num_var_ops && "Found more VarIdxs than logged");
    u64 runtimeValue = GEP->op_values[varIdxsHit];
    ++varIdxsHit;

    z3::expr Expr = State.Ctx.bv_val((uint64_t) runtimeValue, getWidth(Op));
    State.addToDepsMap(Op, Expr);
  }
}

static void dep__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  Dep *D = (Dep *)Msg;
  DEBUG_STR("DEP: id: %lu, value: %lu\n", D->id, D->value);
  incStat("Deps Logged");
  Value *V = getValueFromID(State, D->id);
  VERBOSE_IR(errs() << "\t" << *V << "\n");
  unsigned Sz = getWidth(V->getType());
  State.addToDepsMap(V, State.Ctx.bv_val((uint64_t) D->value, Sz));
}

static void loop_start__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  LoopStart *LS = (LoopStart *)Msg;
  DEBUG_STR("LOOP_START: id: %lu\n", LS->id);

  Instruction *I = getInstructionFromID(State, LS->id);

  LoopInfo &LI = State.getAnalysisInfo(I->getFunction())->LI;
  Loop *L = LI.getLoopFor(I->getParent());
  assert(L && "found loop_start outside of a loop?");
  VERBOSE_IR(errs() << "\tLoop: "; LOOP_NAME(L));

  // Both useful debug info and also forces loops to be
  // named in the order they appear
  StringRef LoopName = State.LoopHandler.getNameFor(L);
  _unused(LoopName);
  DEBUG_STRV("\tIn Z3, loop known as {0}\n", LoopName);

  // Figure out the Parent ID for frame. It is always the enclosing 'scope'
  // of the frame, so it's either the parent loop (if the loop is nested),
  // or the outer function scope (if it's not)
  StackFrameInfo* Frame = State.getStackFrame();
  auto &LoopFrames = Frame->LoopFrames;
  uint64_t ParentID = Frame->FrameID;
  Loop *Parent = L->getParentLoop();

  auto CurrentFrame = LoopFrames.begin();

  // If the loop is a sub-loop:
  if (Parent) {
    // Find its parent in the existing stack
    auto findParent = [&Parent](const LoopFrameInfoPtr &Iter) {
      return Iter->Loop == Parent;
    };

    CurrentFrame =
      std::find_if(LoopFrames.begin(), LoopFrames.end(), findParent);
    release_assert(
        CurrentFrame != LoopFrames.end(),
        "Trying to process sub-loop, but its parent loop is missing\n");
    ParentID = CurrentFrame->get()->FrameID;

    // We don't want to delete the parent, we want to get rid of everything
    // below it
    CurrentFrame++;
  }
  LoopFrameInfoPtr NewFrame = State.getNewLoopFrame(L, ParentID);

  // The frame is now either: a.) the end of the stack, b.) a sibling loop
  // our loop, or c.) a previous iteration of our loop. In case a, we can
  // just add our loop. In case b or c, we want to nuke the frame and all of
  // its children (so anything after it on the loop stack), In case c, we
  // also want to save it to the new frame's previousIteration field

  // We're in case c:
  if (CurrentFrame != LoopFrames.end() && CurrentFrame->get()->Loop == L) {
    // Save this frame as LastIteration -- used for phi nodes to access
    // values from previous iterations
    NewFrame->LastIteration = *CurrentFrame;
    // If we're not in server mode, we only need to track one iteration back
    if (!ServerMode) {
      CurrentFrame->get()->LastIteration = nullptr;
    }
  }

  // Loop only runs in cases b and c.
  //
  // Before erasing, migrate DepsMap and OpsMap entries from the frames being
  // discarded so their values remain findable after erasure.
  //
  // Destination depends on which frame is being migrated:
  // - Case c, old frame for loop L (LF->Loop == L): migrate into NewFrame.
  //   After erasure, getFrameFor(V) for values in L finds NewFrame (the new
  //   iteration's frame), so that's where the data must live.
  // - All other frames (inner loops, or sibling loops in case b): migrate into
  //   the function stack frame. After erasure, getFrameFor(V) for those inner
  //   loops falls back to the function stack frame via getFrameForLoop returning
  //   nullptr.
  //
  // Migrate DepsMap/OpsMap from inner/sibling loop frames (case b) into the
  // function stack frame, so their values remain findable after erasure via
  // the getFrameForLoop nullptr fallback. Do NOT migrate case c (the previous
  // iteration of loop L itself) — those entries are stale and would poison
  // NewFrame; PHI nodes access them via NewFrame->LastIteration instead.
  for (auto It = CurrentFrame; It != LoopFrames.end(); ++It) {
    LoopFrameInfo *LF = It->get();
    if (LF->Loop == L)
      continue;
    for (const auto &KV : LF->DepsMap)
      Frame->DepsMap[KV.first] = KV.second;
    for (const auto &KV : LF->OpsMap)
      for (const auto &TypeOp : KV.second)
        if (TypeOp.second)
          Frame->OpsMap[KV.first][TypeOp.first] = TypeOp.second;
  }
  LoopFrames.erase(CurrentFrame, LoopFrames.end());

  VERBOSE_LOOPS(errs() << "\tAdding frame for loop: ";
                LOOP_NAME(NewFrame->Loop));
  // Add our new frame!
  LoopFrames.push_back(NewFrame);
  VERBOSE_LOOPS(errs() << "\tLoopFrames now has " << LoopFrames.size()
                       << " entries\n");

  // Calculate the iterations for this loop and put them in the correct frame
  State.LoopHandler.calculateIterationsFor(L);
}

static void fn_start__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  FnSpec *FS = (FnSpec *)Msg;
  DEBUG_STR("FN_START : id: %lu\n", FS->id);
  Function *F = getFunctionFromID(State, FS->id);
  DEBUG_STRV("\tFunction: {0}\n", F->getName());
  State.pushFrame(State.getNewStackFrame(F));
  VERBOSE_LOOPS(State.peekFrames());
}

static void fn_end__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  FnSpec *FS = (FnSpec *)Msg;
  DEBUG_STR("FN_END : id: %lu\n", FS->id);
  Function *F = getFunctionFromID(State, FS->id);
  DEBUG_STRV("\tFunction: {0}\n", F->getName());
  assert(State.numFrames() > 0 && "Ending a function that has no start?");
  State.setLastReturnedFrameInfo(State.popFrame());
  release_assert(State.getLastReturnedFrameInfo()->Function == F,
                 "Function start and end are out of alignment");
  VERBOSE_LOOPS(State.peekFrames());
}

// Process taint generated by our libfuzzer driver (see DFSanMain.cpp and
// dfsan_log.cpp:dfsan_log_libfuzzer_entrypoint for more details
// - We need to add a buffer representing the data
// - We need to mark that buffer as tainted.
static void fuzz_taint__process(State &StateIn, void *msg) {
  SymState &State = (SymState &) StateIn;
  FuzzTaint *F = (FuzzTaint *) msg;

  DEBUG_STR("FUZZ_TAINT: size: %ld addr: %#lx label: %u\n",
            F->size, F->addr, F->label);

  z3::expr Expr = State.Ctx.bv_val((uint64_t) F->size, 64);
  BufferOp *Buffer = new BufferOp(OP_NO_ID, Expr, F->size, F->addr);
  State.Ops.push_back(Buffer);
  State.addMappedMemory(Buffer);

  // Input functions don't generate taint on their return value so
  // there's no need to add them to the OpsMap
  InputOp *op = new InputOp(0);
  State.Ops.push_back(op);
  markMemory(State, op, F->addr, F->size, ExprType::base);
}

static void setjmp__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  JmpSpec *JS = (JmpSpec *)Msg;
  DEBUG_STR("SETJMP : env: %lu\n", JS->env);
  State.saveSetJmpFrame(JS->env);
}

static void longjmp__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  JmpSpec *JS = (JmpSpec *)Msg;
  DEBUG_STR("LONGJMP : env: %lu\n", JS->env);
  State.restoreSetJmpFrame(JS->env);
}

static void fread__process(State &StateIn, void *msg) {
  SymState &State = (SymState &) StateIn;
  Fread *M = (Fread *) msg;

  DEBUG_STR("FREAD: id %lu stream_id %#lx file_offset %lu size %lu nmemb %lu nmemb_label %u\n",
            M->id, M->stream_id, M->file_offset, M->size, M->nmemb, M->nmemb_label);

  Instruction *Call = getInstructionFromID(State, M->id);
  z3::expr FileSize = State.getOrCreateFileSize(M->stream_id);
  z3::expr Offset   = State.Ctx.bv_val((uint64_t)M->file_offset, 64);
  z3::expr Size     = State.Ctx.bv_val((uint64_t)M->size, 64);

  z3::expr Nmemb = M->nmemb_label
      ? State.getSymbolicOrConcreteBaseExprFor(
            Call->getOperand(2), M->nmemb_label, M->nmemb, 64,
            "fread nmemb parameter")
      : State.Ctx.bv_val((uint64_t)M->nmemb, 64);

  // available_bytes = max(0, file_size - offset)
  z3::expr AvailBytes = z3::ite(z3::ugt(FileSize, Offset),
                                FileSize - Offset,
                                State.Ctx.bv_val((uint64_t)0, 64));
  // available_items = available_bytes / size  (unsigned division)
  z3::expr AvailItems = z3::udiv(AvailBytes, Size);
  // ret = min(nmemb, available_items)
  z3::expr RetExpr = z3::ite(z3::ult(AvailItems, Nmemb), AvailItems, Nmemb);

  ExprOp *Op = new ExprOp(RetExpr);
  State.Ops.push_back(Op);
  State.addToOpsMap(Call, Op, ExprType::base);
}

static void fgetc__process(State &StateIn, void *msg) {
  SymState &State = (SymState &) StateIn;
  Fgetc *M = (Fgetc *) msg;

  DEBUG_STR("FGETC: id %lu stream_id %#lx file_offset %lu\n",
            M->id, M->stream_id, M->file_offset);

  Instruction *Call = getInstructionFromID(State, M->id);

  // Use InputOp naming convention: **value_0_{start:x}_{end:x}_little
  uint64_t FileOffset = M->file_offset;
  std::string Name = formatv("**value_0_{0:x}_{1:x}_little",
                             FileOffset, FileOffset);
  z3::expr ByteExpr = State.Ctx.bv_const(Name.c_str(), 8);
  // fgetc returns int (32-bit) — zero-extend the byte
  z3::expr RetExpr = z3::zext(ByteExpr, 24);

  ExprOp *Op = new ExprOp(RetExpr);
  State.Ops.push_back(Op);
  State.addToOpsMap(Call, Op, ExprType::base);
}

static void ftell__process(State &StateIn, void *msg) {
  SymState &State = (SymState &) StateIn;
  Ftell *M = (Ftell *) msg;

  DEBUG_STR("FTELL: id %lu stream_id %#lx\n", M->id, M->stream_id);

  Instruction *Call = getInstructionFromID(State, M->id);
  z3::expr FileSize = State.getOrCreateFileSize(M->stream_id);

  ExprOp *Op = new ExprOp(FileSize);
  State.Ops.push_back(Op);
  State.addToOpsMap(Call, Op, ExprType::base);
}

static void feof__process(State &StateIn, void *msg) {
  SymState &State = (SymState &) StateIn;
  Feof *M = (Feof *) msg;

  DEBUG_STR("FEOF: id %lu stream_id %#lx file_offset %lu\n",
            M->id, M->stream_id, M->file_offset);

  Instruction *Call = getInstructionFromID(State, M->id);
  z3::expr FileSize = State.getOrCreateFileSize(M->stream_id);
  z3::expr Offset   = State.Ctx.bv_val((uint64_t)M->file_offset, 64);

  // feof returns non-zero iff the stream is at or past end-of-file.
  unsigned RetWidth = cast<IntegerType>(Call->getType())->getBitWidth();
  z3::expr RetExpr = z3::ite(z3::uge(Offset, FileSize),
                             State.Ctx.bv_val(1u, RetWidth),
                             State.Ctx.bv_val(0u, RetWidth));

  ExprOp *Op = new ExprOp(RetExpr);
  State.Ops.push_back(Op);
  State.addToOpsMap(Call, Op, ExprType::base);
}

static void fgets__process(State &StateIn, void *msg) {
  SymState &State = (SymState &) StateIn;
  Fgets *M = (Fgets *) msg;

  DEBUG_STR("FGETS: id %lu stream_id %#lx file_offset %lu\n",
            M->id, M->stream_id, M->file_offset);

  Instruction *Call = getInstructionFromID(State, M->id);
  z3::expr FileSize = State.getOrCreateFileSize(M->stream_id);
  z3::expr Offset   = State.Ctx.bv_val((uint64_t)M->file_offset, 64);

  // fgets returns non-NULL iff there was data to read (offset < file_size).
  // Model as 1/0 in 64 bits to match the pointer-width return type.
  z3::expr RetExpr = z3::ite(z3::ult(Offset, FileSize),
                             State.Ctx.bv_val((uint64_t)1, 64),
                             State.Ctx.bv_val((uint64_t)0, 64));

  ExprOp *Op = new ExprOp(RetExpr);
  State.Ops.push_back(Op);
  State.addToOpsMap(Call, Op, ExprType::base);
}

// Return 10^k as a 64-bit integer.
static uint64_t pow10u(u32 k) {
  uint64_t r = 1;
  for (u32 i = 0; i < k; ++i) r *= 10;
  return r;
}

static void sprintf__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  SprintfInfo *M = (SprintfInfo *) Msg;

  DEBUG_STR("SPRINTF: id %lu dest %#lx dest_arg_num %u n_bytes %lu "
            "n_str_segs %u n_int_segs %u\n",
            M->id, M->dest, M->dest_arg_num, M->n_bytes,
            M->n_str_segs, M->n_int_segs);

  Instruction *Call = getInstructionFromID(State, M->id);

  // For each %s segment, propagate symbolic memory state from the source
  // string into the corresponding region of the destination buffer.
  for (u32 I = 0; I < M->n_str_segs; ++I) {
    const SprintfStrSeg &Seg = M->str_segs[I];
    copyMemory(State, Seg.src_addr, M->dest + Seg.dest_offset, Seg.len);
  }

  // For each %d/%i/%x/%X segment, model each output character as a symbolic
  // expression of the integer argument.
  //
  // Decimal model (%d/%i): char[i] = '0' + (|X| / 10^(k-1-i)) % 10.
  // Hex model    (%x/%X): char[i] = hex_char((X / 16^(k-1-i)) % 16),
  //   where hex_char(n) = ite(n < 10, '0' + n, ('a'/'A' - 10) + n).
  //   X is treated as an unsigned bit pattern; is_negative is always 0.
  //
  // Both models are correct for unpadded and zero-padded (%0Nd, %02x) formats.
  // Zero-padding falls out naturally: high-order positions of a small value
  // evaluate to 0, giving '0' + 0 = '0', which matches the padded output.
  //
  // Space-padded formats (%Nd without a leading zero) are NOT supported.
  // The alternate-form flag (%#x/%#X) is NOT supported.
  for (u32 I = 0; I < M->n_int_segs; ++I) {
    const SprintfIntSeg &Seg = M->int_segs[I];

    Value *ArgVal = Call->getOperand(Seg.arg_num);

    std::optional<z3::expr> XOpt =
        State.getExprFor(ArgVal, ExprType::base, /*FailOK=*/true);
    if (!XOpt) {
      DEBUG_STR("SPRINTF dec seg %u: argument not symbolic, skipping\n", I);
      continue;
    }

    z3::expr X = *XOpt;
    unsigned Width = X.get_sort().bv_size();
    u32 NumDigits = Seg.len;
    z3::expr ZeroChar = State.Ctx.bv_val((uint64_t)'0', 8);

    bool IsHex = (Seg.fmt_char == 'x' || Seg.fmt_char == 'X');

    if (IsHex) {
      // Hex model: each output nibble is (X / 16^(k-1-D)) % 16.
      // X is treated as unsigned; no sign byte.
      z3::expr SixteenExpr = State.Ctx.bv_val((uint64_t)16, Width);
      z3::expr TenExpr     = State.Ctx.bv_val((uint64_t)10, Width);
      // base_letter - 10: offset such that (base_letter - 10) + nybble gives
      // the correct letter for nybble in [10, 15].
      uint64_t LetterOff = (Seg.fmt_char == 'X') ? ('A' - 10) : ('a' - 10);
      z3::expr LetterOffExpr = State.Ctx.bv_val(LetterOff, 8);

      for (u32 D = 0; D < NumDigits; ++D) {
        // pow16 = 16^(k-1-D); use left-shift to avoid large literal warnings.
        uint64_t Pow16   = (uint64_t)1 << (4 * (NumDigits - 1 - D));
        z3::expr Div16   = State.Ctx.bv_val(Pow16, Width);

        // nybble_val = (X / 16^(k-1-D)) % 16  — value in [0, 15]
        z3::expr NybbleVal = z3::urem(z3::udiv(X, Div16), SixteenExpr);

        // Map 0-9 → '0'-'9', 10-15 → 'a'-'f' or 'A'-'F'.
        z3::expr IsDecDigit = z3::ult(NybbleVal, TenExpr);
        z3::expr DigitByte  = ZeroChar + NybbleVal.extract(7, 0);
        z3::expr LetterByte = LetterOffExpr + NybbleVal.extract(7, 0);
        z3::expr ByteExpr   = z3::ite(IsDecDigit, DigitByte, LetterByte);

        uint64_t Addr = M->dest + Seg.dest_offset + D;
        ExprOp *Op = new ExprOp(ByteExpr);
        State.Ops.push_back(Op);
        markByte(State, Addr, 0, Op, ExprType::base);
      }
    } else {
      // Decimal model (%d/%i).
      // For negative values the logger already excluded the '-' byte from
      // dest_offset/len, so we work with the absolute value for the digits.
      z3::expr ValExpr = Seg.is_negative ? -X : X;
      z3::expr TenExpr = State.Ctx.bv_val((uint64_t)10, Width);

      // Model the sign byte symbolically so the mutator can reason about it.
      // The byte at dest_offset-1 is '-' iff X < 0 (signed); otherwise it
      // holds the leading digit of the positive representation.
      //
      // Limitation: this model is conditioned on the concrete digit count k.
      // If a mutation flips the sign, the output length changes (e.g., "-42"
      // → "42"), which the fixed-width model cannot represent.
      if (Seg.is_negative) {
        z3::expr LeadDiv   = State.Ctx.bv_val(pow10u(NumDigits - 1), Width);
        z3::expr LeadDigit = z3::urem(z3::udiv(X, LeadDiv), TenExpr);
        z3::expr LeadByte  = ZeroChar + LeadDigit.extract(7, 0);
        z3::expr IsNeg     = (X.extract(Width - 1, Width - 1) ==
                              State.Ctx.bv_val(1u, 1));
        z3::expr SignByte  = z3::ite(IsNeg,
                                     State.Ctx.bv_val((uint64_t)'-', 8),
                                     LeadByte);
        ExprOp *SignOp = new ExprOp(SignByte);
        State.Ops.push_back(SignOp);
        markByte(State, M->dest + Seg.dest_offset - 1, 0, SignOp, ExprType::base);
      }

      for (u32 D = 0; D < NumDigits; ++D) {
        uint64_t Divisor = pow10u(NumDigits - 1 - D);
        z3::expr DivExpr  = State.Ctx.bv_val(Divisor, Width);

        // digit_val = (|X| / 10^(k-1-D)) % 10  — a value in [0, 9]
        z3::expr DigitVal = z3::urem(z3::udiv(ValExpr, DivExpr), TenExpr);
        // Truncate to 8 bits (safe: value ≤ 9 < 256) and add ASCII '0'.
        z3::expr ByteExpr = ZeroChar + DigitVal.extract(7, 0);

        uint64_t Addr = M->dest + Seg.dest_offset + D;
        ExprOp *Op = new ExprOp(ByteExpr);
        State.Ops.push_back(Op);
        markByte(State, Addr, 0, Op, ExprType::base);
      }
    }
  }

  // Model the return value as the concrete byte count written.
  unsigned RetWidth = cast<IntegerType>(Call->getType())->getBitWidth();
  z3::expr RetExpr = State.Ctx.bv_val((uint64_t)M->n_bytes, RetWidth);

  ExprOp *Op = new ExprOp(RetExpr);
  State.Ops.push_back(Op);
  State.addToOpsMap(Call, Op, ExprType::base);
}

static void sscanf__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  SscanfInfo *M = (SscanfInfo *) Msg;

  DEBUG_STR("SSCANF: id %lu src %#lx n_items %u n_str_segs %u n_int_segs %u\n",
            M->id, M->src, M->n_items, M->n_str_segs, M->n_int_segs);

  Instruction *Call = getInstructionFromID(State, M->id);

  // For each %s/%c segment, propagate symbolic memory state from the input
  // string to the output buffer.
  for (u32 I = 0; I < M->n_str_segs; ++I) {
    const ScanfStrSeg &Seg = M->str_segs[I];
    copyMemory(State, M->src + Seg.src_offset, Seg.dst_addr, Seg.len);
  }

  // For each %d/%i/%x/%X segment, model the output integer as a symbolic
  // expression of the input digit bytes.
  //
  // Decimal model (%d/%i): output = sum_i (byte[i] - '0') * 10^(k-1-i),
  // then negated if is_negative.  The concrete sign byte at src_offset-1 is
  // not modeled; is_negative records its presence.
  //
  // Hex model (%x/%X):
  //   nibble(b) = ite(b<='9', b-'0', ite(b<='F', b-'A'+10, b-'a'+10))
  //   output = sum_i  nibble(byte[i]) * 16^(k-1-i)
  //
  // Digit bytes absent from State.Memory (concrete) contribute 0 to the
  // symbolic sum; if no digit byte is symbolic the segment is skipped.
  for (u32 I = 0; I < M->n_int_segs; ++I) {
    const ScanfIntSeg &Seg = M->int_segs[I];
    u32 OutWidth = (u32)Seg.write_size * 8;
    bool IsHex = (Seg.fmt_char == 'x' || Seg.fmt_char == 'X');

    z3::expr OutputExpr = State.Ctx.bv_val((uint64_t)0, OutWidth);
    bool AnySymbolic = false;

    for (u32 D = 0; D < Seg.len; ++D) {
      uint64_t ByteAddr = M->src + Seg.src_offset + D;
      if (!State.Memory.count(ByteAddr) ||
          !State.Memory[ByteAddr].count(ExprType::base))
        continue;

      const MemWrite &MW = State.Memory[ByteAddr].at(ExprType::base);
      std::optional<z3::expr> ByteExprOpt = getExprForByte(State, MW);
      if (!ByteExprOpt) continue;
      AnySymbolic = true;

      z3::expr Byte8 = *ByteExprOpt;  // 8-bit
      // Widen to output integer width (no-op when OutWidth == 8).
      z3::expr ByteW = (OutWidth == 8) ? Byte8 : z3::zext(Byte8, OutWidth - 8);

      z3::expr DigitVal(State.Ctx);
      if (IsHex) {
        z3::expr NineExpr  = State.Ctx.bv_val((uint64_t)'9', OutWidth);
        z3::expr BigFExpr  = State.Ctx.bv_val((uint64_t)'F', OutWidth);
        z3::expr Zero0Expr = State.Ctx.bv_val((uint64_t)'0', OutWidth);
        z3::expr UpperOffExpr = State.Ctx.bv_val((uint64_t)('A' - 10), OutWidth);
        z3::expr LowerOffExpr = State.Ctx.bv_val((uint64_t)('a' - 10), OutWidth);
        DigitVal = z3::ite(z3::ule(ByteW, NineExpr),
                           ByteW - Zero0Expr,
                           z3::ite(z3::ule(ByteW, BigFExpr),
                                   ByteW - UpperOffExpr,
                                   ByteW - LowerOffExpr));
      } else {
        z3::expr Zero0Expr = State.Ctx.bv_val((uint64_t)'0', OutWidth);
        DigitVal = ByteW - Zero0Expr;
      }

      uint64_t PlaceValue = IsHex
        ? ((uint64_t)1 << (4 * (Seg.len - 1 - D)))
        : pow10u(Seg.len - 1 - D);
      z3::expr PlaceExpr = State.Ctx.bv_val(PlaceValue, OutWidth);

      OutputExpr = OutputExpr + DigitVal * PlaceExpr;
    }

    if (!AnySymbolic) {
      DEBUG_STR("SSCANF int seg %u: no symbolic input bytes, skipping\n", I);
      continue;
    }

    // Apply two's-complement negation for negative %d/%i values.
    if (Seg.is_negative)
      OutputExpr = -OutputExpr;

    // Use a single ExprOp for all output bytes so that a multi-byte load of
    // the output variable finds one unique SrcOp* — getLoadExpr requires this.
    // When the load width equals the ExprOp expression width (the common case:
    // a full int/long load for comparison), getLoadExpr returns E->Expr
    // directly.  The byte offset J is stored so narrower loads can extract the
    // right slice via getLoadExpr's offset logic.
    ExprOp *Op = new ExprOp(OutputExpr);
    State.Ops.push_back(Op);
    for (u8 J = 0; J < Seg.write_size; ++J) {
      markByte(State, Seg.dst_addr + J, J, Op, ExprType::base);
    }
  }

  // Model the return value symbolically so that branches on count != N give
  // the solver/mutator enough info to flip them.
  //
  // For each logged integer segment, the item succeeded because its first
  // digit byte was valid.  If that byte is symbolic, contribute
  //   ite(isdigit(byte), 1, 0)   for %d/%i
  //   ite(isxdigit(byte), 1, 0)  for %x/%X
  // so that the solver can model "make this byte non-digit → item fails".
  // Concrete first bytes (always valid since the item was logged) contribute 1.
  // String/char segments are treated as concrete 1 (simplified).
  //
  // Note: this is a non-short-circuit sum model.  It may over-count when an
  // earlier item fails and later items have symbolic first bytes, but it gives
  // the correct count for the observed concrete execution and provides useful
  // symbolic constraints for branch flipping.
  unsigned RetWidth = cast<IntegerType>(Call->getType())->getBitWidth();
  z3::expr Bv0 = State.Ctx.bv_val((uint64_t)0, RetWidth);
  z3::expr Bv1 = State.Ctx.bv_val((uint64_t)1, RetWidth);
  z3::expr RetExpr = Bv0;

  for (u32 I = 0; I < M->n_int_segs; ++I) {
    const ScanfIntSeg &Seg = M->int_segs[I];
    bool IsHex = (Seg.fmt_char == 'x' || Seg.fmt_char == 'X');
    uint64_t FirstByteAddr = M->src + Seg.src_offset;

    if (State.Memory.count(FirstByteAddr) &&
        State.Memory[FirstByteAddr].count(ExprType::base)) {
      const MemWrite &MW = State.Memory[FirstByteAddr].at(ExprType::base);
      std::optional<z3::expr> ByteExprOpt = getExprForByte(State, MW);
      if (ByteExprOpt) {
        z3::expr Byte8 = *ByteExprOpt;
        z3::expr ByteW = (RetWidth == 8) ? Byte8 : z3::zext(Byte8, RetWidth - 8);
        z3::expr IsValid(State.Ctx);
        if (IsHex) {
          // isxdigit: '0'-'9', 'A'-'F', or 'a'-'f'
          // Unsigned subtraction underflows for bytes below the base,
          // producing a large value that fails the ule check.
          z3::expr Nine = State.Ctx.bv_val((uint64_t)9, RetWidth);
          z3::expr Five = State.Ctx.bv_val((uint64_t)5, RetWidth);
          z3::expr C0   = State.Ctx.bv_val((uint64_t)'0', RetWidth);
          z3::expr CA   = State.Ctx.bv_val((uint64_t)'A', RetWidth);
          z3::expr Ca   = State.Ctx.bv_val((uint64_t)'a', RetWidth);
          IsValid = z3::ite(z3::ule(ByteW - C0, Nine), Bv1,
                    z3::ite(z3::ule(ByteW - CA, Five), Bv1,
                    z3::ite(z3::ule(ByteW - Ca, Five), Bv1,
                            Bv0)));
        } else {
          // isdigit: '0'-'9'
          z3::expr C0   = State.Ctx.bv_val((uint64_t)'0', RetWidth);
          z3::expr Nine = State.Ctx.bv_val((uint64_t)9,   RetWidth);
          IsValid = z3::ite(z3::ule(ByteW - C0, Nine), Bv1, Bv0);
        }
        RetExpr = RetExpr + IsValid;
        continue;
      }
    }
    // Concrete first byte: item was logged as succeeded, so contribute 1.
    RetExpr = RetExpr + Bv1;
  }

  // Str/char segments: simplified — always contribute concrete 1.
  for (u32 I = 0; I < M->n_str_segs; ++I)
    RetExpr = RetExpr + Bv1;

  ExprOp *RetOp = new ExprOp(RetExpr);
  State.Ops.push_back(RetOp);
  State.addToOpsMap(Call, RetOp, ExprType::base);
}

static void fscanf__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  FscanfInfo *M = (FscanfInfo *) Msg;

  DEBUG_STR("FSCANF: id %lu stream_id %#lx file_offset %lu n_items %u "
            "n_str_segs %u n_int_segs %u\n",
            M->id, M->stream_id, M->file_offset,
            M->n_items, M->n_str_segs, M->n_int_segs);

  Instruction *Call = getInstructionFromID(State, M->id);

  // For each %s/%c segment, write symbolic file bytes directly to dst_addr.
  // The temp buffer used at runtime was ephemeral, so State.Memory has no
  // entries for those addresses.  Create symbolic constants from file offsets
  // using the same naming convention as fgetc__process.
  for (u32 I = 0; I < M->n_str_segs; ++I) {
    const ScanfStrSeg &Seg = M->str_segs[I];
    for (u32 J = 0; J < Seg.len; ++J) {
      uint64_t FilePos = M->file_offset + Seg.src_offset + J;
      std::string Name = formatv("**value_0_{0:x}_{1:x}_little",
                                 FilePos, FilePos);
      z3::expr ByteExpr = State.Ctx.bv_const(Name.c_str(), 8);
      ExprOp *Op = new ExprOp(ByteExpr);
      State.Ops.push_back(Op);
      markByte(State, Seg.dst_addr + J, 0, Op, ExprType::base);
    }
  }

  // For each %d/%i/%x/%X segment, model the output integer as a symbolic
  // expression of the input digit bytes from file positions.
  for (u32 I = 0; I < M->n_int_segs; ++I) {
    const ScanfIntSeg &Seg = M->int_segs[I];
    u32 OutWidth = (u32)Seg.write_size * 8;
    bool IsHex = (Seg.fmt_char == 'x' || Seg.fmt_char == 'X');

    z3::expr OutputExpr = State.Ctx.bv_val((uint64_t)0, OutWidth);
    bool AnySymbolic = false;

    for (u32 D = 0; D < Seg.len; ++D) {
      uint64_t FilePos = M->file_offset + Seg.src_offset + D;
      // All file bytes carry fread_label, so they are always symbolic.
      std::string Name = formatv("**value_0_{0:x}_{1:x}_little",
                                 FilePos, FilePos);
      z3::expr Byte8 = State.Ctx.bv_const(Name.c_str(), 8);
      AnySymbolic = true;

      // Widen to output integer width.
      z3::expr ByteW = (OutWidth == 8) ? Byte8 : z3::zext(Byte8, OutWidth - 8);

      z3::expr DigitVal(State.Ctx);
      if (IsHex) {
        z3::expr NineExpr  = State.Ctx.bv_val((uint64_t)'9', OutWidth);
        z3::expr BigFExpr  = State.Ctx.bv_val((uint64_t)'F', OutWidth);
        z3::expr Zero0Expr = State.Ctx.bv_val((uint64_t)'0', OutWidth);
        z3::expr UpperOffExpr = State.Ctx.bv_val((uint64_t)('A' - 10), OutWidth);
        z3::expr LowerOffExpr = State.Ctx.bv_val((uint64_t)('a' - 10), OutWidth);
        DigitVal = z3::ite(z3::ule(ByteW, NineExpr),
                           ByteW - Zero0Expr,
                           z3::ite(z3::ule(ByteW, BigFExpr),
                                   ByteW - UpperOffExpr,
                                   ByteW - LowerOffExpr));
      } else {
        z3::expr Zero0Expr = State.Ctx.bv_val((uint64_t)'0', OutWidth);
        DigitVal = ByteW - Zero0Expr;
      }

      uint64_t PlaceValue = IsHex
        ? ((uint64_t)1 << (4 * (Seg.len - 1 - D)))
        : pow10u(Seg.len - 1 - D);
      z3::expr PlaceExpr = State.Ctx.bv_val(PlaceValue, OutWidth);

      OutputExpr = OutputExpr + DigitVal * PlaceExpr;
    }

    if (!AnySymbolic) {
      DEBUG_STR("FSCANF int seg %u: no symbolic input bytes, skipping\n", I);
      continue;
    }

    if (Seg.is_negative)
      OutputExpr = -OutputExpr;

    ExprOp *Op = new ExprOp(OutputExpr);
    State.Ops.push_back(Op);
    for (u8 J = 0; J < Seg.write_size; ++J) {
      markByte(State, Seg.dst_addr + J, J, Op, ExprType::base);
    }
  }

  // Model the return value — same approach as sscanf__process.
  unsigned RetWidth = cast<IntegerType>(Call->getType())->getBitWidth();
  z3::expr Bv0 = State.Ctx.bv_val((uint64_t)0, RetWidth);
  z3::expr Bv1 = State.Ctx.bv_val((uint64_t)1, RetWidth);
  z3::expr RetExpr = Bv0;

  for (u32 I = 0; I < M->n_int_segs; ++I) {
    const ScanfIntSeg &Seg = M->int_segs[I];
    bool IsHex = (Seg.fmt_char == 'x' || Seg.fmt_char == 'X');
    uint64_t FilePos = M->file_offset + Seg.src_offset;
    std::string Name = formatv("**value_0_{0:x}_{1:x}_little",
                               FilePos, FilePos);
    z3::expr Byte8 = State.Ctx.bv_const(Name.c_str(), 8);
    z3::expr ByteW = (RetWidth == 8) ? Byte8 : z3::zext(Byte8, RetWidth - 8);

    z3::expr IsValid(State.Ctx);
    if (IsHex) {
      z3::expr Nine = State.Ctx.bv_val((uint64_t)9,   RetWidth);
      z3::expr Five = State.Ctx.bv_val((uint64_t)5,   RetWidth);
      z3::expr C0   = State.Ctx.bv_val((uint64_t)'0', RetWidth);
      z3::expr CA   = State.Ctx.bv_val((uint64_t)'A', RetWidth);
      z3::expr Ca   = State.Ctx.bv_val((uint64_t)'a', RetWidth);
      IsValid = z3::ite(z3::ule(ByteW - C0, Nine), Bv1,
                z3::ite(z3::ule(ByteW - CA, Five), Bv1,
                z3::ite(z3::ule(ByteW - Ca, Five), Bv1,
                        Bv0)));
    } else {
      z3::expr C0   = State.Ctx.bv_val((uint64_t)'0', RetWidth);
      z3::expr Nine = State.Ctx.bv_val((uint64_t)9,   RetWidth);
      IsValid = z3::ite(z3::ule(ByteW - C0, Nine), Bv1, Bv0);
    }
    RetExpr = RetExpr + IsValid;
  }

  // Str/char segments: simplified — always contribute concrete 1.
  for (u32 I = 0; I < M->n_str_segs; ++I)
    RetExpr = RetExpr + Bv1;

  ExprOp *RetOp = new ExprOp(RetExpr);
  State.Ops.push_back(RetOp);
  State.addToOpsMap(Call, RetOp, ExprType::base);
}

static void scanf__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  ScanfInfo *M = (ScanfInfo *) Msg;

  DEBUG_STR("SCANF: id %lu file_offset %lu n_items %u "
            "n_str_segs %u n_int_segs %u\n",
            M->id, M->file_offset, M->n_items, M->n_str_segs, M->n_int_segs);

  Instruction *Call = getInstructionFromID(State, M->id);

  // For each %s/%c segment, write symbolic stdin bytes directly to dst_addr.
  // Create symbolic constants from file offsets using the same naming
  // convention as fgetc__process.
  for (u32 I = 0; I < M->n_str_segs; ++I) {
    const ScanfStrSeg &Seg = M->str_segs[I];
    for (u32 J = 0; J < Seg.len; ++J) {
      uint64_t FilePos = M->file_offset + Seg.src_offset + J;
      std::string Name = formatv("**value_0_{0:x}_{1:x}_little",
                                 FilePos, FilePos);
      z3::expr ByteExpr = State.Ctx.bv_const(Name.c_str(), 8);
      ExprOp *Op = new ExprOp(ByteExpr);
      State.Ops.push_back(Op);
      markByte(State, Seg.dst_addr + J, 0, Op, ExprType::base);
    }
  }

  // For each %d/%i/%x/%X segment, model the output integer as a symbolic
  // expression of the input digit bytes from stdin file positions.
  for (u32 I = 0; I < M->n_int_segs; ++I) {
    const ScanfIntSeg &Seg = M->int_segs[I];
    u32 OutWidth = (u32)Seg.write_size * 8;
    bool IsHex = (Seg.fmt_char == 'x' || Seg.fmt_char == 'X');

    z3::expr OutputExpr = State.Ctx.bv_val((uint64_t)0, OutWidth);
    bool AnySymbolic = false;

    for (u32 D = 0; D < Seg.len; ++D) {
      uint64_t FilePos = M->file_offset + Seg.src_offset + D;
      // All stdin bytes carry scanf_label, so they are always symbolic.
      std::string Name = formatv("**value_0_{0:x}_{1:x}_little",
                                 FilePos, FilePos);
      z3::expr Byte8 = State.Ctx.bv_const(Name.c_str(), 8);
      AnySymbolic = true;

      // Widen to output integer width.
      z3::expr ByteW = (OutWidth == 8) ? Byte8 : z3::zext(Byte8, OutWidth - 8);

      z3::expr DigitVal(State.Ctx);
      if (IsHex) {
        z3::expr NineExpr  = State.Ctx.bv_val((uint64_t)'9', OutWidth);
        z3::expr BigFExpr  = State.Ctx.bv_val((uint64_t)'F', OutWidth);
        z3::expr Zero0Expr = State.Ctx.bv_val((uint64_t)'0', OutWidth);
        z3::expr UpperOffExpr = State.Ctx.bv_val((uint64_t)('A' - 10), OutWidth);
        z3::expr LowerOffExpr = State.Ctx.bv_val((uint64_t)('a' - 10), OutWidth);
        DigitVal = z3::ite(z3::ule(ByteW, NineExpr),
                           ByteW - Zero0Expr,
                           z3::ite(z3::ule(ByteW, BigFExpr),
                                   ByteW - UpperOffExpr,
                                   ByteW - LowerOffExpr));
      } else {
        z3::expr Zero0Expr = State.Ctx.bv_val((uint64_t)'0', OutWidth);
        DigitVal = ByteW - Zero0Expr;
      }

      uint64_t PlaceValue = IsHex
        ? ((uint64_t)1 << (4 * (Seg.len - 1 - D)))
        : pow10u(Seg.len - 1 - D);
      z3::expr PlaceExpr = State.Ctx.bv_val(PlaceValue, OutWidth);

      OutputExpr = OutputExpr + DigitVal * PlaceExpr;
    }

    if (!AnySymbolic) {
      DEBUG_STR("SCANF int seg %u: no symbolic input bytes, skipping\n", I);
      continue;
    }

    if (Seg.is_negative)
      OutputExpr = -OutputExpr;

    ExprOp *Op = new ExprOp(OutputExpr);
    State.Ops.push_back(Op);
    for (u8 J = 0; J < Seg.write_size; ++J) {
      markByte(State, Seg.dst_addr + J, J, Op, ExprType::base);
    }
  }

  // Model the return value — same approach as fscanf__process.
  unsigned RetWidth = cast<IntegerType>(Call->getType())->getBitWidth();
  z3::expr Bv0 = State.Ctx.bv_val((uint64_t)0, RetWidth);
  z3::expr Bv1 = State.Ctx.bv_val((uint64_t)1, RetWidth);
  z3::expr RetExpr = Bv0;

  for (u32 I = 0; I < M->n_int_segs; ++I) {
    const ScanfIntSeg &Seg = M->int_segs[I];
    bool IsHex = (Seg.fmt_char == 'x' || Seg.fmt_char == 'X');
    uint64_t FilePos = M->file_offset + Seg.src_offset;
    std::string Name = formatv("**value_0_{0:x}_{1:x}_little",
                               FilePos, FilePos);
    z3::expr Byte8 = State.Ctx.bv_const(Name.c_str(), 8);
    z3::expr ByteW = (RetWidth == 8) ? Byte8 : z3::zext(Byte8, RetWidth - 8);

    z3::expr IsValid(State.Ctx);
    if (IsHex) {
      z3::expr Nine = State.Ctx.bv_val((uint64_t)9,   RetWidth);
      z3::expr Five = State.Ctx.bv_val((uint64_t)5,   RetWidth);
      z3::expr C0   = State.Ctx.bv_val((uint64_t)'0', RetWidth);
      z3::expr CA   = State.Ctx.bv_val((uint64_t)'A', RetWidth);
      z3::expr Ca   = State.Ctx.bv_val((uint64_t)'a', RetWidth);
      IsValid = z3::ite(z3::ule(ByteW - C0, Nine), Bv1,
                z3::ite(z3::ule(ByteW - CA, Five), Bv1,
                z3::ite(z3::ule(ByteW - Ca, Five), Bv1,
                        Bv0)));
    } else {
      z3::expr C0   = State.Ctx.bv_val((uint64_t)'0', RetWidth);
      z3::expr Nine = State.Ctx.bv_val((uint64_t)9,   RetWidth);
      IsValid = z3::ite(z3::ule(ByteW - C0, Nine), Bv1, Bv0);
    }
    RetExpr = RetExpr + IsValid;
  }

  // Str/char segments: simplified — always contribute concrete 1.
  for (u32 I = 0; I < M->n_str_segs; ++I)
    RetExpr = RetExpr + Bv1;

  ExprOp *RetOp = new ExprOp(RetExpr);
  State.Ops.push_back(RetOp);
  State.addToOpsMap(Call, RetOp, ExprType::base);
}

static void mem_compare__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  MemCmpInfo *MC = (MemCmpInfo *)Msg;

  DEBUG_STR("MEM_COMPARE: id %lu s1 %#lx s2 %#lx n %lu bytes_read %lu "
            "case_insensitive %u\n",
            MC->id, MC->s1, MC->s2, MC->n, MC->bytes_read,
            MC->case_insensitive);

  State.addToFrameMap(MC->id);

  Instruction *Call = getInstructionFromID(State, MC->id);

  // Build a byte-wise equality expression over [0, n).
  // For each byte, prefer a symbolic expression from State.Memory; fall back to
  // the concrete value logged at runtime.  This correctly models the common
  // memcmp == 0 / != 0 idiom: the result expression is ite(all_equal, 0, 1).
  //
  // For case-insensitive comparisons (strcasecmp/strncasecmp), when the s2
  // byte is a concrete ASCII letter and s2 has no symbolic state, the
  // per-byte constraint is expanded to a disjunction:
  //   (s1[i] == tolower(c)) || (s1[i] == toupper(c))
  // This correctly models the fact that either case satisfies the comparison.
  z3::expr AllEqual = State.Ctx.bool_val(true);
  bool AnyTainted = false;

  for (uint64_t I = 0; I < MC->n; ++I) {
    std::optional<z3::expr> S1Expr, S2Expr;

    uint64_t S1Addr = MC->s1 + I;
    if (State.Memory.count(S1Addr) &&
        State.Memory[S1Addr].count(ExprType::base)) {
      const MemWrite &M = State.Memory[S1Addr].at(ExprType::base);
      S1Expr = getExprForByte(State, M);
    }
    if (!S1Expr)
      S1Expr = State.Ctx.bv_val((uint64_t)MC->s1_bytes[I], 8);

    uint64_t S2Addr = MC->s2 + I;
    if (State.Memory.count(S2Addr) &&
        State.Memory[S2Addr].count(ExprType::base)) {
      const MemWrite &M = State.Memory[S2Addr].at(ExprType::base);
      S2Expr = getExprForByte(State, M);
    }
    if (!S2Expr)
      S2Expr = State.Ctx.bv_val((uint64_t)MC->s2_bytes[I], 8);

    if (exprContainsVar(*S1Expr) || exprContainsVar(*S2Expr))
      AnyTainted = true;

    z3::expr ByteEqual = (*S1Expr == *S2Expr);
    if (MC->case_insensitive && !exprContainsVar(*S2Expr)) {
      uint8_t c = MC->s2_bytes[I];
      if (isalpha(c)) {
        z3::expr Lower = State.Ctx.bv_val((uint64_t)tolower(c), 8);
        z3::expr Upper = State.Ctx.bv_val((uint64_t)toupper(c), 8);
        ByteEqual = (*S1Expr == Lower) || (*S1Expr == Upper);
      }
    }
    AllEqual = AllEqual && ByteEqual;
  }

  require_void_msg(AnyTainted, "MEM_COMPARE: no symbolic bytes found, skipping");

  // Model the return value as ite(all_equal, 0, 1) using the bit-width of
  // the call's integer return type (always int = 32 bits in practice).
  unsigned RetWidth =
      cast<IntegerType>(Call->getType())->getBitWidth();
  z3::expr ResultExpr = z3::ite(AllEqual,
                                State.Ctx.bv_val(0, RetWidth),
                                State.Ctx.bv_val(1, RetWidth));

  VERBOSE_Z3(errs() << format("\tMEM_COMPARE result expr:\n\t  %s\n",
                              EXPR_TO_STR(ResultExpr, "\n\t  ")));

  ExprOp *Op = new ExprOp(ResultExpr);
  State.Ops.push_back(Op);
  State.addToOpsMap(Call, Op, ExprType::base);
}

// Reads 'Bytes' little-endian bytes from State.Memory starting at Addr,
// falling back to bits of ConcreteVal for any untainted byte.
// Returns nullopt if no byte was symbolic.
static std::optional<z3::expr> readMemLE(SymState &State, uint64_t Addr,
                                         unsigned Bytes,
                                         uint64_t ConcreteVal) {
  bool AnySymbolic = false;
  std::vector<z3::expr> ByteExprs;
  ByteExprs.reserve(Bytes);
  for (unsigned B = 0; B < Bytes; ++B) {
    uint64_t ByteAddr = Addr + B;
    if (State.Memory.count(ByteAddr) &&
        State.Memory[ByteAddr].count(ExprType::base)) {
      auto Opt = getExprForByte(State, State.Memory[ByteAddr].at(ExprType::base));
      if (Opt) {
        ByteExprs.push_back(*Opt);
        AnySymbolic = true;
        continue;
      }
    }
    uint8_t Concrete = (ConcreteVal >> (B * 8)) & 0xFF;
    ByteExprs.push_back(State.Ctx.bv_val((uint64_t)Concrete, 8));
  }
  if (!AnySymbolic) return std::nullopt;
  // Build little-endian: ByteExprs[0] is LSB, ByteExprs[Bytes-1] is MSB.
  z3::expr Result = ByteExprs[0];
  for (unsigned B = 1; B < Bytes; ++B)
    Result = z3::concat(ByteExprs[B], Result);
  return Result;
}

// Writes a Z3 expression as 'Bytes' little-endian bytes into State.Memory.
// Expr must have exactly Bytes*8 bits.
static void writeMemLE(SymState &State, uint64_t Addr,
                       z3::expr Expr, unsigned Bytes) {
  for (unsigned B = 0; B < Bytes; ++B) {
    z3::expr ByteExpr = Expr.extract(B * 8 + 7, B * 8);
    ExprOp *Op = new ExprOp(ByteExpr);
    State.Ops.push_back(Op);
    markByte(State, Addr + B, 0, Op, ExprType::base);
  }
}

static void gmtime__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  Gmtime *M = (Gmtime *) Msg;

  DEBUG_STR("GMTIME: id %lu timep %#lx tm_addr %#lx time_val %ld\n",
            M->id, M->timep, M->tm_addr, (long)M->time_val);

  // Read the 8-byte time_t from State.Memory.  Bail if not symbolic.
  auto TOpt = readMemLE(State, M->timep, 8, (uint64_t)M->time_val);
  if (!TOpt) {
    LLVM_DEBUG(errs() << "GMTIME: *timep not symbolic, skipping\n");
    return;
  }
  z3::expr T = *TOpt; // 64-bit bitvector

  // Decompose T into time-of-day fields using unsigned modular arithmetic.
  // Struct tm field byte offsets on Linux x86-64 (int = 4 bytes):
  //   0:tm_sec  4:tm_min  8:tm_hour  12:tm_mday  16:tm_mon  20:tm_year
  //   24:tm_wday  28:tm_yday  32:tm_isdst
  z3::expr V86400 = State.Ctx.bv_val((uint64_t)86400, 64);
  z3::expr V3600  = State.Ctx.bv_val((uint64_t)3600, 64);
  z3::expr V60    = State.Ctx.bv_val((uint64_t)60, 64);

  z3::expr SecsInDay = z3::urem(T, V86400);
  z3::expr HourExpr  = z3::udiv(SecsInDay, V3600).extract(31, 0);
  z3::expr MinExpr   = z3::udiv(z3::urem(SecsInDay, V3600), V60).extract(31, 0);
  z3::expr SecExpr   = z3::urem(SecsInDay, V60).extract(31, 0);

  writeMemLE(State, M->tm_addr + 0, SecExpr,  4);
  writeMemLE(State, M->tm_addr + 4, MinExpr,  4);
  writeMemLE(State, M->tm_addr + 8, HourExpr, 4);
  // mday/mon/year/wday/yday/isdst require Gregorian calendar arithmetic and
  // are not modelled symbolically; they remain untainted (concrete) in the
  // parser, correctly reflecting that DFSan does not taint them at runtime.
}

static void file_write__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  FileWrite *M = (FileWrite *) Msg;

  DEBUG_STR("FILE_WRITE: id %lu dev %lu ino %lu off %lu count %lu before %lu label %u\n",
            M->id, M->dev, M->ino, M->off, M->count, M->size_before,
            M->count_label);

  z3::expr Count = State.Ctx.bv_val((uint64_t)M->count, 64);
  if (M->count_label) {
    Instruction *Call = getInstructionFromID(State, M->id);
    // write(fd, buf, count) and pwrite(fd, buf, count, off): operand 2.
    Count = State.getSymbolicOrConcreteBaseExprFor(
        Call->getOperand(2), M->count_label, M->count, 64, "write count");
  }
  z3::expr End = State.Ctx.bv_val((uint64_t)M->off, 64) + Count;

  auto Key = std::make_pair((uint64_t)M->dev, (uint64_t)M->ino);
  auto It = State.FileSizeModels.find(Key);
  z3::expr Prev = It == State.FileSizeModels.end()
      ? State.Ctx.bv_val((uint64_t)M->size_before, 64)
      : It->second;
  // A write extends the file to its end or leaves the size alone.
  z3::expr Size = z3::ite(z3::ugt(End, Prev), End, Prev);
  if (It == State.FileSizeModels.end())
    State.FileSizeModels.emplace(Key, Size);
  else
    It->second = Size;
}

static void stat_size__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  StatSize *M = (StatSize *) Msg;

  DEBUG_STR("STAT_SIZE: id %lu stream %#lx dev %lu ino %lu addr %#lx size %lu\n",
            M->id, M->stream_id, M->dev, M->ino, M->size_addr, M->size);

  std::optional<z3::expr> SizeExpr;
  if (M->stream_id) {
    SizeExpr = State.getOrCreateFileSize(M->stream_id);
  } else {
    auto It = State.FileSizeModels.find(
        std::make_pair((uint64_t)M->dev, (uint64_t)M->ino));
    if (It != State.FileSizeModels.end())
      SizeExpr = It->second;
  }
  if (!SizeExpr) {
    LLVM_DEBUG(errs() << "STAT_SIZE: no size model for the file, skipping\n");
    return;
  }
  // st_size is an 8-byte off_t; the runtime labelled exactly those bytes.
  writeMemLE(State, M->size_addr, *SizeExpr, 8);
}

static void file_data_write__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  FileData *M = (FileData *) Msg;

  DEBUG_STR("FILE_DATA_WRITE: id %lu dev %lu ino %lu off %lu addr %#lx count %lu\n",
            M->id, M->dev, M->ino, M->file_off, M->addr, M->count);

  auto &File = State.FileData[std::make_pair((uint64_t)M->dev, (uint64_t)M->ino)];
  for (uint64_t I = 0; I < M->count; I++) {
    auto It = State.Memory.find(M->addr + I);
    if (It == State.Memory.end())
      File.erase(M->file_off + I);
    else
      File[M->file_off + I] = It->second;
  }
}

static void file_data_read__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  FileData *M = (FileData *) Msg;

  DEBUG_STR("FILE_DATA_READ: id %lu dev %lu ino %lu off %lu addr %#lx count %lu\n",
            M->id, M->dev, M->ino, M->file_off, M->addr, M->count);

  auto FileIt = State.FileData.find(
      std::make_pair((uint64_t)M->dev, (uint64_t)M->ino));
  if (FileIt == State.FileData.end())
    return;
  auto &File = FileIt->second;
  for (uint64_t I = 0; I < M->count; I++) {
    auto It = File.find(M->file_off + I);
    if (It == File.end()) {
      State.Memory.erase(M->addr + I);
      continue;
    }
    // Copy of the MemWrites: markByte may rehash State.Memory.
    MemWrites Ms = It->second;
    for (const auto &Elt : Ms)
      markByte(State, M->addr + I, Elt.second.Offset, Elt.second.SrcOp,
               Elt.first);
  }
}

static void mktime__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  Mktime *M = (Mktime *) Msg;

  DEBUG_STR("MKTIME: id %lu tm_addr %#lx time_val %ld\n",
            M->id, M->tm_addr, (long)M->time_val);

  Instruction *Call = getInstructionFromID(State, M->id);

  // Read 4-byte symbolic expressions for sec/min/hour from State.Memory,
  // falling back to their concrete values for any untainted bytes.
  // Struct tm field byte offsets: sec=0, min=4, hour=8.
  auto readField = [&](unsigned FieldOff, s32 Concrete) -> z3::expr {
    auto Opt = readMemLE(State, M->tm_addr + FieldOff, 4, (uint64_t)Concrete);
    if (Opt) return *Opt;
    return State.Ctx.bv_val((uint64_t)Concrete, 32);
  };

  z3::expr SecS  = z3::sext(readField(0, M->tm_sec),  32);
  z3::expr MinS  = z3::sext(readField(4, M->tm_min),  32);
  z3::expr HourS = z3::sext(readField(8, M->tm_hour), 32);

  if (!exprContainsVar(SecS) && !exprContainsVar(MinS) &&
      !exprContainsVar(HourS)) {
    LLVM_DEBUG(errs() << "MKTIME: no symbolic sec/min/hour fields, skipping\n");
    return;
  }

  // Approximate model: T = S_sec + S_min*60 + S_hour*3600 + day_offset
  // day_offset absorbs the concrete mday/mon/year/timezone contribution.
  int64_t ConcreteDayOffset =
      (int64_t)M->time_val -
      ((int64_t)M->tm_sec + (int64_t)M->tm_min * 60 +
       (int64_t)M->tm_hour * 3600);

  z3::expr V60    = State.Ctx.bv_val((uint64_t)60,   64);
  z3::expr V3600  = State.Ctx.bv_val((uint64_t)3600, 64);
  z3::expr DayOff = State.Ctx.bv_val((uint64_t)ConcreteDayOffset, 64);

  z3::expr TExpr = SecS + MinS * V60 + HourS * V3600 + DayOff;

  ExprOp *Op = new ExprOp(TExpr);
  State.Ops.push_back(Op);
  State.addToOpsMap(Call, Op, ExprType::base);
}

static void memmem__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &) StateIn;
  MemMemInfo *MM = (MemMemInfo *)Msg;

  DEBUG_STR("MEMMEM: id %lu haystack %#lx haystack_len %lu needle_len %lu "
            "ret_ptr %#lx\n",
            MM->id, MM->haystack, MM->haystack_len, MM->needle_len,
            MM->ret_ptr);

  State.addToFrameMap(MM->id);

  Instruction *Call = getInstructionFromID(State, MM->id);

  // If memmem returned NULL, model the return as a concrete 0.
  if (MM->ret_ptr == 0) {
    ExprOp *Op = new ExprOp(State.Ctx.bv_val((uint64_t)0, 64));
    State.Ops.push_back(Op);
    State.addToOpsMap(Call, Op, ExprType::base);
    return;
  }

  // The needle was found at offset O = ret_ptr - haystack.
  // Build AllBytesMatch: for each byte k in [0, needle_len),
  //   haystack[O+k] (from State.Memory if symbolic, else concrete needle byte)
  //   must equal needle_bytes[k].
  uint64_t Offset = MM->ret_ptr - MM->haystack;
  z3::expr AllBytesMatch = State.Ctx.bool_val(true);
  bool AnyTainted = false;

  for (uint64_t K = 0; K < MM->needle_len; ++K) {
    uint64_t HAddr = MM->haystack + Offset + K;
    std::optional<z3::expr> HExpr;

    if (State.Memory.count(HAddr) &&
        State.Memory[HAddr].count(ExprType::base)) {
      const MemWrite &MW = State.Memory[HAddr].at(ExprType::base);
      HExpr = getExprForByte(State, MW);
    }
    if (!HExpr)
      HExpr = State.Ctx.bv_val((uint64_t)MM->needle_bytes[K], 8);

    if (exprContainsVar(*HExpr))
      AnyTainted = true;

    z3::expr NExpr = State.Ctx.bv_val((uint64_t)MM->needle_bytes[K], 8);
    AllBytesMatch = AllBytesMatch && (*HExpr == NExpr);
  }

  require_void_msg(AnyTainted,
                   "MEMMEM: no symbolic bytes at match offset, skipping");

  // Model: ite(AllBytesMatch, ret_ptr, 0).
  z3::expr ResultExpr = z3::ite(AllBytesMatch,
                                State.Ctx.bv_val((uint64_t)MM->ret_ptr, 64),
                                State.Ctx.bv_val((uint64_t)0, 64));

  VERBOSE_Z3(errs() << format("\tMEMMEM result expr:\n\t  %s\n",
                              EXPR_TO_STR(ResultExpr, "\n\t  ")));

  ExprOp *Op = new ExprOp(ResultExpr);
  State.Ops.push_back(Op);
  State.addToOpsMap(Call, Op, ExprType::base);
}

static void cpp_new__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &)StateIn;
  CppNew *NewMsg = (CppNew *)Msg;

  DEBUG_STR("CPP_NEW: size: %lu address: %#lx\n", NewMsg->size, NewMsg->address);

  z3::expr Expr = State.Ctx.bv_val((uint64_t)NewMsg->size, 64);
  BufferOp *Buffer = new BufferOp(OP_NO_ID, Expr, NewMsg->size, NewMsg->address);
  State.Ops.push_back(Buffer);
  State.addMappedMemory(Buffer);
}

static void cpp_delete__process(State &StateIn, void *Msg) {
  SymState &State = (SymState &)StateIn;
  CppDelete *DelMsg = (CppDelete *)Msg;

  DEBUG_STR("CPP_DELETE: %#lx\n", DelMsg->address);

  State.removeMappedMemory(DelMsg->address);
}

// External symbols
namespace __dfsan {

const MsgFuncs SymFuncs[NUM_MESSAGE_TYPES] = {
  { unknown__unpack, unknown__process, unknown__free_unpacked, (u32) -1 },
  { nullptr, load__process, nullptr, sizeof(Load) },
  { nullptr, store__process, nullptr, sizeof(Store) },
  { nullptr, binary__process, nullptr, sizeof(Binary) },
  { nullptr, return__process, nullptr, sizeof(Return) },
  { nullptr, mem_transfer__process, nullptr, sizeof(MemTransfer) },
  { nullptr, mem_set__process, nullptr, sizeof(MemSet) },
  { nullptr, mem_clear__process, nullptr, sizeof(MemClear) },
  { nullptr, branch__process, nullptr, sizeof(Branch) },
  { nullptr, select__process, nullptr, sizeof(Select) },
  { nullptr, phinode__process, nullptr, sizeof(PHINode) },
  { nullptr, input__process, nullptr, sizeof(Input) },
  { malloc__unpack, malloc__process, generic__free, 0 },
  { calloc__unpack, calloc__process, generic__free, 0 },
  { nullptr, alloc__process, nullptr, sizeof(Alloc) },
  { nullptr, free__process, nullptr, sizeof(Free) },
  { nullptr, switch__process, nullptr, sizeof(Switch) },
  { gep__unpack, gep__process, generic__free, 0 },
  { nullptr, argument__process, nullptr, sizeof(__dfsan::Argument) },
  { nullptr, fn_start__process, nullptr, sizeof(FnSpec) },
  { nullptr, fn_end__process, nullptr, sizeof(FnSpec) },
  { nullptr, loop_start__process, nullptr, sizeof(LoopStart) },
  { nullptr, dep__process, nullptr, sizeof(Dep)},
  { input_fn__unpack, input_fn__process, generic__free, 0 },
  { strcpy__unpack, strcpy__process, generic__free, 0 },
  { strncpy__unpack, strncpy__process, generic__free, 0 },
  { nullptr, strdup__process, nullptr, sizeof(StrDup) },
  { strindexof__unpack, strindexof__process, generic__free, 0 },
  { nullptr, dyn_alloc__process, nullptr, sizeof(DynAlloc) },
  { nullptr, realloc__process, nullptr, sizeof(Realloc) },
  { output__unpack, output__process, generic__free, 0 },
  { nullptr, fuzz_taint__process, nullptr, sizeof(FuzzTaint) },
  { nullptr, setjmp__process, nullptr, sizeof(JmpSpec) },
  { nullptr, longjmp__process, nullptr, sizeof(JmpSpec) },
  { nullptr, ctype__process, nullptr, sizeof(CType) },
  { nullptr, fread__process, nullptr, sizeof(Fread) },
  { nullptr, fgetc__process, nullptr, sizeof(Fgetc) },
  { nullptr, ftell__process, nullptr, sizeof(Ftell) },
  { mem_compare__unpack, mem_compare__process, generic__free, 0 },
  { nullptr, feof__process, nullptr, sizeof(Feof) },
  { nullptr, fgets__process, nullptr, sizeof(Fgets) },
  { sprintf__unpack, sprintf__process, generic__free, 0 },
  { sscanf__unpack, sscanf__process, generic__free, 0 },
  { nullptr, gmtime__process, nullptr, sizeof(Gmtime) },
  { nullptr, mktime__process, nullptr, sizeof(Mktime) },
  { memmem__unpack, memmem__process, generic__free, 0 },
  { fscanf__unpack, fscanf__process, generic__free, 0 },
  { scanf__unpack, scanf__process, generic__free, 0 },
  { nullptr, cpp_new__process, nullptr, sizeof(CppNew) },
  { nullptr, cpp_delete__process, nullptr, sizeof(CppDelete) },
  { nullptr, phi_implicit__process, nullptr, sizeof(PhiImplicit) },
  { nullptr, store_implicit__process, nullptr, sizeof(StoreImplicit) },
  { nullptr, arg_implicit__process, nullptr, sizeof(ArgImplicit) },
  { nullptr, file_write__process, nullptr, sizeof(FileWrite) },
  { nullptr, stat_size__process, nullptr, sizeof(StatSize) },
  { nullptr, file_data_write__process, nullptr, sizeof(FileData) },
  { nullptr, file_data_read__process, nullptr, sizeof(FileData) },
};

} // namespace __dfsan
