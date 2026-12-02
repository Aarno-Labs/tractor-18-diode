//===-- dfsan_parse_symstate.cpp ----------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Implementation of state management for the symbolic execution parser.
// Contains SymState method implementations, InstToExpr visitor methods,
// frame management, memory tracking, and server mode functionality.
//===----------------------------------------------------------------------===//
#include <algorithm>
#include <fstream>
#include <memory>
#include <streambuf>

#define JSON_NOEXCEPTION
#include "dfsan/dfsan_utils/json.hpp"

#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/IR/Instruction.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/xxhash.h"

#include <unistd.h>
#include <z3++.h>
#include <zlib.h>

#include "dfsan_parse.h"
#include "dfsan_parse_sym.h"
#include "dfsan_parse_json.h"
#include "dfsan_parse_symstate.h"
#include "dfsan_parse_expr_utils.h"
#include "dfsan_parse_memory_utils.h"
#include "dfsan_parse_op_utils.h"
#include "dfsan_parse_string_utils.h"
#include "dfsan/dfsan_utils/dfsan_proto.h"
#include "dfsan/dfsan_utils/dfsan_utils.h"
#include "dfsan/dfsan_utils/require.h"
#include "dfsan/dfsan_utils/ir_utils.h"
#include "loop_handler_sym.h"

using namespace llvm;
using namespace __dfsan;
using namespace dfsan_util;
using json = nlohmann::json;

// C++ doesn't let us initialize this inside the struct ;/
uint64_t FrameInfo::CurrFrameID = 0;

namespace {
// True when V has no frame-local meaning (non-instruction) or belongs to the
// current stack frame's function. False flags a cross-function reference.
//
// A cross-function hit is legitimate: DFSan instrumentation emits saveArgsToTLS
// stores to __dfsan_arg_id_tls *before* calls that later optimization passes
// can delete (inlining), leaving orphan writes in the IR. If an uninstrumented
// STL template instantiation then sits between two instrumented calls (e.g. a
// libstdc++ helper defined in the shared library), nothing overwrites that TLS
// slot. The callee's prologue reads the stale ID and logs it as the arg's
// runtime_id — pointing into a sibling function's IR. The parser can't recover
// an expression for that value (its frame is long popped), so callers that
// handle nullopt gracefully (argument__process falls back to the logged
// concrete value) should not abort on this. Previously a release_assert.
static inline bool valueInCurrentFn(SymState &State, const Value *V) {
  const Instruction *I = dyn_cast<Instruction>(V);
  if (!I)
    return true;
  Function *F = State.getStackFrame()->Function;
  return I->getFunction() == F;
}

// Look up an expression from the dependency map
static std::optional<z3::expr> getFromDeps(SymState &State, Value *V) {
  auto Expr = State.getFromDepsMap(V);
  if (Expr) {
    VERBOSE_IR(errs() << "\tFound dep for " << *V << ": "
                      << Expr->to_string() << "\n");
    return Expr;
  }
  VERBOSE_IR(errs() << "\tFailed to find dep for " << *V << "\n");
  return std::nullopt;
}
} // anonymous namespace

//===----------------------------------------------------------------------===//
// Memory Management Methods
//===----------------------------------------------------------------------===//

// Marks the passed memory range as having been allocated by the passed buffer.
//
// The malloc memory vector is kept ordered for fast access.
void SymState::addMappedMemory(const BufferOp *Buffer) {
  ParserRange NewRange = {Buffer->Address,
                          Buffer->Address + Buffer->Size - 1};
  if (!MallocMemory.size()) {
    MallocMemory.push_back(std::make_pair(NewRange, Buffer));
    DEBUG_STR("\tAdded memory range %#lx:%#lx for buffer %p\n",
              NewRange.Start, NewRange.End, (const void *)Buffer);
    return;
  }

  auto Compare = [](const std::pair<ParserRange, const BufferOp *> &Elem,
                    const ParserRange &Val) {
    return Elem.first < Val;
  };

  // Get the first Range with a Start larger than NewRange's (ie. the range
  // that would go after NewRange)
  auto Where = std::lower_bound(MallocMemory.begin(), MallocMemory.end(),
                                 NewRange, Compare);

  // XXX: Add code to check that we're not intersecting another existing
  // range
  MallocMemory.insert(Where, std::make_pair(NewRange, Buffer));

  DEBUG_STR("\tAdded memory range %#lx:%#lx for buffer %p\n",
            NewRange.Start, NewRange.End, (const void *)Buffer);
}

void SymState::removeMappedMemory(u64 BaseAddress) {
  auto Compare = [](const std::pair<ParserRange, const BufferOp *> &Elem,
                    const u64 &Val) {
    return Elem.first.Start < Val;
  };

  // This should give us the first range with Start equal or larger to
  // BaseAddress
  auto Where = std::lower_bound(MallocMemory.begin(), MallocMemory.end(),
                                 BaseAddress, Compare);
  if (Where == MallocMemory.end()) {
    // This can happen if the free is for an untainted malloc
    DEBUG_STR("Unknown malloc to free at address %#lx\n", BaseAddress);
    return;
  }

  ParserRange &ToDelete = Where->first;
  if (ToDelete.Start != BaseAddress) {
    // This can happen if the free is for an untainted malloc
    DEBUG_STR("Unknown malloc to free at address %#lx\n", BaseAddress);
    return;
  }

  DEBUG_STR("\tDeleting memory range %#lx:%#lxfor buffer %p\n",
            ToDelete.Start, ToDelete.End, (const void *)Where->second);

  MallocMemory.erase(Where);
}

// Find the Malloc that contains the passed address. If no malloc is found
// returns nullptr.
const BufferOp *SymState::findBuffer(u64 Address) const {
  // Get the first Range with a Start larger than Address. Our target will be
  // the range *before* that one. If we were to use just '<' then our target
  // could be either the one returned by lower_bound or the one before.
  auto Compare = [](const std::pair<ParserRange, const BufferOp *> &Elem,
                    const u64 &Val) {
    return Elem.first.Start <= Val;
  };

  // This should give us the first range with Start larger than Address
  auto Where = std::lower_bound(MallocMemory.begin(), MallocMemory.end(),
                                 Address, Compare);

  if (Where == MallocMemory.begin()) {
    return nullptr;
  }

  // This is a pair #lazy
  auto Candidate = *(Where - 1);
  ParserRange &Range = Candidate.first;

  if (Range.End < Address) {
    return nullptr;
  }

  return Candidate.second;
}

//===----------------------------------------------------------------------===//
// String Expression Methods
//===----------------------------------------------------------------------===//

// Create a new StringExpr. This needs to be its own method because, every time
// we create a stringExpr, we also want to create its corresponding StringInfo
// metadata, which we'll need on the python side of things
//
// Return nullptr if the string is untainted, because we don't want to handle
// operations on untainted strings -- if the string is untainted, we can't
// control its contents, so having expressions for its operations is useless
StringExpr *SymState::getStringExpr(uint64_t ID, uint64_t Addr,
                                     uint64_t Len) {
  std::vector<StringInfo::TaintedChar> Chars;
  for (uint64_t Idx = 0; Idx < Len; Idx++) {
    uint64_t CharAddr = Addr + Idx;
    require_cont(Memory.count(CharAddr));

    const MemWrites &Ms = Memory[CharAddr];

    require_cont(Ms.count(ExprType::base));

    const MemWrite M = Ms.at(ExprType::base);
    std::optional<z3::expr> Expr = getExprForByte(*this, M);
    release_assert(
        Expr,
        format("Couldn't get expression for tainted byte at %#lx\n",
               CharAddr));

    Chars.emplace_back(Idx, *Expr);
  }

  require(Chars.size(), nullptr);

  StringExpr *Expr = new StringExpr(ID, Addr, Len, Chars[0]);
  StringInfos[Expr->StrVarName] = StringInfo(Addr, Len, std::move(Chars));
  return Expr;
}

//===----------------------------------------------------------------------===//
// Frame Management Methods
//===----------------------------------------------------------------------===//

void SymState::dumpFrames(bool verbose) {
  errs() << "Stack Frames:\n";
  for (const auto &Frame : currentFrameStack()) {
    dump(*Frame, errs(), 2, verbose);
  }

  errs() << "Previous Stack Frames\n";
  if (LastReturnedFrameInfos.count(CurrentThreadID)) {
    dump(*getLastReturnedFrameInfo(), errs(), 2, verbose);
  } else {
    errs() << "  None\n";
  }
}

void SymState::peekFrames() {
  errs() << "Stack Frames:\n";
  for (const auto &Frame : currentFrameStack()) {
    errs() << "  " << Frame->FrameID << "\n";
  }
  errs() << "Previous Stack Frame\n";
  if (LastReturnedFrameInfos.count(CurrentThreadID)) {
    errs() << "  " << getLastReturnedFrameInfo()->FrameID << "\n";
  } else {
    errs() << "  None\n";
  }
}

// Because of the way LLVM IR is defined, only instructions can belong to loops,
// so check if it's an instruction, and then check if it belongs to a loop
Loop *SymState::getLoopFor(const Value *V) {
  if (const Instruction *I = dyn_cast<Instruction>(V)) {
    LoopInfo &LI = getAnalysisInfo(I->getFunction())->LI;
    return LI.getLoopFor(I->getParent());
  }

  return nullptr;
}

// Given a Value, get the frame that it belongs to. If the value doesn't belong
// to a loop, it belongs to the stack frame. If it is an instruction that
// belongs to a loop, look through the loop frames until we find the frame
// corresponding to the instruction's loop
FrameInfo *SymState::getFrameFor(const Value *V) {
  if (!valueInCurrentFn(*this, V)) {
    // DepsMap/OpsMap on the current frame won't have V; downstream lookups
    // return nullopt and FailOK callers degrade to concrete values.
    return currentFrameStack().back().get();
  }
  LoopFrameInfo *LoopFrame = getFrameForLoop(getLoopFor(V), V);
  if (LoopFrame) {
    return LoopFrame;
  } else {
    return currentFrameStack().back().get();
  }
}

LoopFrameInfo *SymState::getFrameForLoop(const Loop *L, const Value *OriginV) {
  require(L, nullptr);
  for (auto LFrame : currentFrameStack().back()->LoopFrames) {
    if (LFrame->Loop == L) {
      return LFrame.get();
    }
  }

  // The loop's frame has been erased (e.g. a sibling loop started after this
  // loop exited, clearing its frame). The value defined inside the completed
  // loop is still referenced from the new context — valid in SSA when the
  // completed loop always executes before the sibling loop. Fall back to the
  // function stack frame so the caller can degrade gracefully instead of
  // crashing.
  LLVM_DEBUG(
    errs() << "[WARN] getFrameForLoop: loop frame not found, falling back to "
              "function frame. Loop:\n"
           << *L << "\n";
    if (OriginV) errs() << "  Origin value: " << *OriginV << "\n";
  );
  return nullptr;
}

//===----------------------------------------------------------------------===//
// InstToExpr Methods
//===----------------------------------------------------------------------===//

// Finds the requested Value if we have it in the ops map, and gets its
// expression. If the value cannot be found or the operand associated with
// it is not an ExprOp or something else goes wrong, None is returned, at
// which point InstToExpr will walk the IR attempting to calculate the
// answer.
std::optional<z3::expr> InstToExpr::lookupExprFor(Value *V) {
  VERBOSE_Z3(errs() << "\tLooking for expression for Value " << *V << "\n");

  if (GlobalVariable *G = dyn_cast<GlobalVariable>(V)) {

    // We don't log global constants so just return None for its expression.
    // If we ever decide that we want to deal with them (mostly used in
    // look-up tables or built by the compiler to speed up switch statements)
    // then we could either log their address, or have a symbol for the base
    // address that we don't really care about when trying to find an overflow
    // (as far fetched as that overflow may be).
    if (G->isConstant()) {
      // Only present when a string op recorded the literal's address.
      if (std::optional<z3::expr> Expr = State->getGlobalExpr(G))
        return Expr;
      VERBOSE_Z3(errs() << "\tIgnorning global constant " << *G << "\n");
      return std::nullopt;
    }

    // External declarations (no definition in this module) and thread-locals
    // never receive an ALLOC message: externals have no storage we track,
    // and thread-locals are resolved per-thread via llvm.threadlocal.address
    // at runtime rather than being laid out at a fixed address. Treat them
    // as opaque, same as constants, so the caller can fall through to the
    // generic bv_const base-address handling.
    if (!G->hasInitializer() || G->isThreadLocal()) {
      VERBOSE_Z3(errs() << "\tIgnoring external/thread-local global " << *G
                        << "\n");
      return std::nullopt;
    }

    VERBOSE_Z3(errs() << "\tGetting expr for non-constant global " << *G
                      << "\n");
    // May be nullopt if the DFSan pass's logGlobals() skipped G (no
    // ArrayType in its layout → no ALLOC record). The caller
    // (IrToZ3::visitValue) falls through to the generic GlobalValue
    // bv_const base-address handling in that case. See
    // SymState::getGlobalExpr for the full rationale.
    return State->getGlobalExpr(G);
  }

  Op *TheOp = State->getFromOpsMap(V, CurrentType);
  if (!TheOp) {
    VERBOSE_Z3(errs() << "\t\tValue is not in the ops map, all done\n");
    return std::nullopt;
  }

  if (LoadOp *Load = dyn_cast<LoadOp>(TheOp)) {
    std::optional<z3::expr> Expr = getLoadExpr(*State, Load);
    // A byte load behind a narrower value (an i1 through memory): its bits.
    if (Expr && Expr->is_bv() && V->getType()->isIntegerTy()) {
      unsigned W = V->getType()->getIntegerBitWidth();
      if (W < Expr->get_sort().bv_size())
        Expr = Expr->extract(W - 1, 0);
    }
    VERBOSE_Z3(
      if (Expr) {
        errs() << "\t\tFound load expr: " << Expr->to_string() << "\n";
      } else {
        errs() << "\t\tFound load without expr\n";
    });

    return Expr;
  }

  if (ExprOp *TheExprOp = dyn_cast<ExprOp>(TheOp)) {
    VERBOSE_Z3(errs() << "\t\tFound exprOp: "
                      << TheExprOp->Expr.to_string() << "\n");
    return TheExprOp->Expr;
  }

  errs() << "Found a non-expr, non-load as part of an operand tree "
         << "for value " << *V << "\n";
  exit(EXIT_FAILURE);
}

std::optional<z3::expr> InstToExpr::lookupFallbackExprFor(Value *V) {
  return getFromDeps(*State, V);
}

std::optional<z3::expr> InstToExpr::lookupMemoryAt(LoadInst &LI, uint64_t Addr) {
  const auto &DL = LI.getModule()->getDataLayout();
  uint64_t Sz = DL.getTypeStoreSize(LI.getType());

  // Only bother if at least one byte in the range is symbolically tracked
  bool AnyTainted = false;
  for (uint64_t I = 0; I < Sz; ++I) {
    if (State->Memory.count(Addr + I)) {
      AnyTainted = true;
      break;
    }
  }
  if (!AnyTainted)
    return std::nullopt;

  LoadOp *Op = memorySrcOperation(*State, Addr, Sz, false, &LI, CurrentType);
  if (!Op)
    return std::nullopt;

  auto Expr = getLoadExpr(*State, Op);
  delete Op;
  return Expr;
}

//===----------------------------------------------------------------------===//
// Expression Methods
//===----------------------------------------------------------------------===//

bool SymState::wasMemtransferTainted(llvm::Value *V) {
  return getExprFor(V, ExprType::memtransfer, true).has_value();
}

// Our instVisitor entry point
std::optional<z3::expr> SymState::getExprFor(Value *V, ExprType Type,
                                              bool FailOK) {
  if (!valueInCurrentFn(*this, V)) {
    // Cross-function reference: no expression in the current frame. Return
    // nullopt so FailOK callers (argument__process) fall back to the logged
    // concrete value. WARN so a real frame-tracking bug doesn't hide silently.
    WARN(errs() << "\tWARNING: cross-function value at message "
                << MessageCount << "; belongs to "
                << cast<Instruction>(V)->getFunction()->getName()
                << " but current frame is "
                << getStackFrame()->Function->getName() << "\n");
    return std::nullopt;
  }
  ExprWalker.TopLevelRequest = V;
  ExprWalker.CurrentType = Type;
  ExprWalker.MemoTag = (unsigned)Type;
  std::optional<z3::expr> Expr = ExprWalker.getExprFor(V);
  // In theory, if the instrumented program is compiled without
  // -dfsan-propagate-unsupported-taint (the default), we should never hit here.
  // Hitting this indicates that either 1.) there's a bug in the
  // PropagateUnsupportedTaint code or 2.) there's a bug somewhere in the parser
  // Currently, at least some of the cwebp hits of this are known to be from

  //
  // If you see this and want to debug why it's happening, re-run on a debug
  // build and pass -debug-after=num where num is a number lower than the number
  // printed in the message below.
  //
  // FailOK means that we expect the getExprFor call to possibly fail. This
  // happens most notably when we attempt to get the value for a phi, as there
  // are two possible places to look, and it is valid for the first look to fail
  //
  // XXX: If you're running should_taint_overreads, you're going to get a lot
  // more of these since there will be expressions from memtransfers and not for
  // base expressions and vice-versa. Until we have typed taint, I don't think
  // there's much we can do about it without being *hilariously* inefficient and
  // recalculating expressions for all taint types every time we try to get the
  // expressions for each taint type. Or caching, which is going to be nightmare
  if (!Expr && !FailOK) {
    WARN({
      errs() << "\tWARNING: Failed to find expr for should-be-logged-value "
             << " with ExprType: " << (int) Type << " at message "
             << MessageCount << ": " << *V << "\n";
      if (Instruction *I = dyn_cast<Instruction>(V)) {
        const DILocation *Loc = getDebugLoc(I);
        errs() << format(
            "\tWARNING: Value is an instruction located at %s:%d:%d\n",
            getPath(Loc).c_str(), getLine(Loc), getCol(Loc));
      }
    });
  }

  return Expr;
}

// Gets the expression for the passed value which may or may not be tainted.
// - Label is the taint that was assigned to it at runtime
// - ConcreteValue is the concrete value that it had at runtime.
// - ConcreteValueSize is the size, in bits, that the concrete value should have
// - StrForMsgs is an identifier to be used in the error/warning messages that
//   may be generated by this function.
//
// If the Value is tainted, we will attempt to get its symbolic expression
// using getExprFor. If that fails we will crash out (release_assert).
// If we do get an expression but it has no symbolic variables a warning message
// will be printed.
//
// If the Value is not tainted, we will create an expression for it with the
// passed concreate value and add it to the deps map. We add it to the Deps map
// so that in server mode the Value can be queried for (e.g. by Aikido).
z3::expr SymState::getSymbolicOrConcreteBaseExprFor(Value *V, dfsan_label Label,
                                                    u64 ConcreteValue,
                                                    unsigned ConcreteValueSize,
                                                    const StringRef StrForMsgs) {
  if (Label) {
    std::optional<z3::expr> SymbolicExpr =
        getExprFor(V, ExprType::base);
    // Note that this may happen since we currently don't have full coverage for
    // all possible ways taint can be propagated (e.g. "functional" function
    // calls). If you get this, try to figure out why it happened and ideally
    // fix the root cause instead of removing this assert.
    release_assert(SymbolicExpr,
                   "Couldn't get expression for tainted " << StrForMsgs
                   << ".\n"
                   << "LLVM Value: " << *V << "\n"
                   << "Taint label: " << Label << "\n");

    if (!exprContainsVar(*SymbolicExpr)) {
      errs() << "WARNING: Expression for tainted " << StrForMsgs
             << "doesn't have any variables.\n"
             << "Tainted value is: " << *V << "\n"
             << "Variable-less Expression: " << SymbolicExpr->to_string() << "\n";
    }
    return *SymbolicExpr;
  }

  z3::expr ConcreteExpr = Ctx.bv_val((uint64_t) ConcreteValue, ConcreteValueSize);
  addToDepsMap(V, ConcreteExpr);

  return ConcreteExpr;
}

//===----------------------------------------------------------------------===//
// File Size Variable Methods
//===----------------------------------------------------------------------===//

z3::expr SymState::getOrCreateFileSize(uint64_t stream_id) {
  auto it = FileSizeVars.find(stream_id);
  if (it != FileSizeVars.end())
    return it->second;
  std::string Name = llvm::formatv("file_size_{0:x}", stream_id);
  z3::expr V = Ctx.bv_const(Name.c_str(), 64);
  FileSizeVars.insert({stream_id, V});
  return V;
}

//===----------------------------------------------------------------------===//
// Output Methods
//===----------------------------------------------------------------------===//

// A "thread-entry" bottom frame is the natural shape of a thread that was
// killed mid-execution rather than returning normally. Daemon/server traces
// (nginx, mavrelay, etc.) are intentionally killed to capture logs, so every
// live thread's bottom frame will be either `main` or something that runs as a
// thread start.
//
// Heuristic: the name is `main`, or it contains "thread" somewhere. That
// catches the std::thread trampolines across libstdc++ (`_ZNSt6thread…`) and
// libc++ (`_ZNSt3__16thread…`) via their literal "thread" class-name bytes in
// the mangled form, plus the common user-code convention of naming
// pthread/boost start routines `*_thread` / `thread_*`. A non-matching bottom
// frame indicates a real missing FN_END (exception unwind, exit() called deep
// in the stack, etc.).
bool __dfsan::isThreadEntryFrame(llvm::Function *F) {
  if (!F)
    return false;
  StringRef Name = F->getName();
  if (Name == "main")
    return true;
  if (Name.contains("thread"))
    return true;
  return false;
}

void SymState::reportLeftoverFrames() {
  size_t TotalFrames = 0;
  size_t NonEmptyThreads = 0;
  bool AllDaemonShape = true;
  for (auto &KV : FrameStacks) {
    if (KV.second.empty())
      continue;
    NonEmptyThreads++;
    TotalFrames += KV.second.size();
    if (!isThreadEntryFrame(KV.second.front()->Function))
      AllDaemonShape = false;
  }

  if (TotalFrames == 0)
    return;

  if (AllDaemonShape) {
    errs() << "INFO: program ended with " << TotalFrames << " leftover frames "
           << "across " << NonEmptyThreads << " threads (daemon-style "
           << "termination — every thread's bottom frame is a thread entry)\n";
    return;
  }

  errs() << "WARNING: program ended with " << TotalFrames
         << " leftover frames across " << NonEmptyThreads
         << " threads, not 0 as expected\n";
  for (auto &KV : FrameStacks) {
    if (KV.second.empty())
      continue;
    llvm::Function *Bottom = KV.second.front()->Function;
    const char *Marker = isThreadEntryFrame(Bottom) ? "" : " [non-entry bottom]";
    errs() << "  Thread " << KV.first << " (" << KV.second.size()
           << " frames)" << Marker << ":\n";
    // Top of stack (most recently pushed) first.
    for (auto It = KV.second.rbegin(); It != KV.second.rend(); ++It) {
      llvm::Function *F = (*It)->Function;
      errs() << "    - " << (F ? F->getName() : StringRef("<null>"))
             << " (FrameID " << (*It)->FrameID << ")\n";
    }
  }
}

namespace {
// Streambuf that gzips what is written to it into a file.
class GzipBuf : public std::streambuf {
  gzFile F;
  bool Ok;
  char Buf[1 << 16];

  bool flushBuf() {
    int N = pptr() - pbase();
    if (Ok && N)
      Ok = gzwrite(F, pbase(), N) == N;
    setp(Buf, Buf + sizeof(Buf));
    return Ok;
  }

protected:
  int_type overflow(int_type C) override {
    if (!flushBuf())
      return traits_type::eof();
    if (!traits_type::eq_int_type(C, traits_type::eof()))
      sputc(traits_type::to_char_type(C));
    return traits_type::not_eof(C);
  }
  int sync() override { return flushBuf() ? 0 : -1; }

public:
  explicit GzipBuf(const std::string &Fn)
      : F(gzopen(Fn.c_str(), "wb")), Ok(F != nullptr) {
    setp(Buf, Buf + sizeof(Buf));
  }
  ~GzipBuf() { close(); }

  // Flushes and closes the file; false if any write failed.
  bool close() {
    flushBuf();
    if (F && gzclose(F) != Z_OK)
      Ok = false;
    F = nullptr;
    return Ok;
  }
};
} // namespace

void SymState::output(std::string Fn) {
  reportLeftoverFrames();
  LOG(printStats());
  if (PrintStats) {
    errs() << "\n======= PROCESSING STATS =======\n";
    errs() << format("Tainted branches processed:       %lu\n",
                     NumBranchesProcessed);
    errs() << format("  => Z3 exprs built successfully: %lu (%.1f%%)\n",
                     NumBranchExprsBuilt,
                     NumBranchesProcessed
                         ? 100.0 * NumBranchExprsBuilt / NumBranchesProcessed
                         : 0.0);
    errs() << format("Total copyMemory bytes:           %lu\n",
                     NumCopyMemoryBytes);
    errs() << format("Peak tainted memory map size:     %lu bytes\n",
                     Memory.size());
  }

  DEBUG_STR("Saving output to %s\n", Fn.c_str());

  // Streaming JSON output was attempted: instead of building the full nlohmann
  // DOM in memory and calling dump() once, each element was serialised directly
  // to the ofstream via nlohmann::detail::serializer. The saving was negligible
  // because the bottleneck is the to_smt2() work inside exprToString, not the
  // DOM construction or file write.
  json SinksOutput;
  uint32_t n = 0;
  uint32_t Sz = Sinks.size();
  LOG(errs() << format("Got %lu sinks\n", Sz));
  for (const Sink *S : Sinks) {
    LOG(errs() << format("\rSink [%u/%u] ", ++n, Sz));
    DEBUG_STR("Sink of type %d, has %lu branches\n",
              S->getKind(), S->Branches.size());
    SinksOutput.emplace_back(S);
  }

  json Output;
  Output["sinks"] = SinksOutput;
  if (Returns.size())
    Output["returns"] = Returns;
  LOG(errs() << formatv("\nNumber of sinks generated: {0}\n", Sz));

  if (BranchExpr) {
    // Emit synthetic overflow branches from value accumulators.
    LoopHandler.emitAccumulatorBranches(Ctx, Ops, CurrBranches);

    if (CurrBranches.size()) {
      Output["extra"] = CurrBranches;
      DEBUG_STR("%lu leftover branches\n", CurrBranches.size());
    }
  }

  Output["string_metadata"] = StringInfos;
  Output["index_of_metadata"] = IndexOfInfos;

  // Build the z3_dictionary: all unique Z3 AST nodes referenced by any
  // expression field above, in topological order (children before parents).
  // Each entry is a raw SMT2 declare-fun or define-fun string. Expression
  // fields contain just a short node name (e.g. "node_97432") rather than
  // a full SMT2 expansion. The consumer must load the dictionary before
  // parsing individual expression fields.
  // Omitted when --use-dictionary-serializer=false, in which case expression
  // fields contain full self-contained SMT2 strings.
  if (dfsan_util::useDictionarySerializer()) {
    json DictJson = json::array();
    for (auto &[Name, Defn] : dfsan_util::getDictEntries())
      DictJson.push_back(Defn);
    Output["z3_dictionary"] = DictJson;
  }

  // A name ending in .gz gets gzip output, anything else plain JSON.
  std::unique_ptr<GzipBuf> Gz;
  std::ofstream FileF;
  if (StringRef(Fn).ends_with(".gz"))
    Gz = std::make_unique<GzipBuf>(Fn);
  else
    FileF.open(Fn);
  std::ostream OutputF(Gz ? static_cast<std::streambuf *>(Gz.get())
                          : FileF.rdbuf());
  if (PrettyPrint)
    OutputF << std::setw(2) << Output << std::endl;
  else
    OutputF << Output << std::endl;

  bool Written = OutputF.good();
  if (Gz) {
    Written &= Gz->close();
  } else {
    FileF.close();
    Written &= !FileF.fail();
  }
  if (!Written) {
    // Don't leave a truncated file for a later reader to trust.
    if (sys::fs::is_regular_file(Fn))
      sys::fs::remove(Fn);
    errs() << "FATAL: Couldn't write output file " << Fn << "\n";
    // This can run inside the atexit handler, where exit() is not allowed.
    _exit(EXIT_FAILURE);
  }

  LOG(errs() << format("Size of a single Op: %lu\n", sizeof(Op)));
  LOG(errs() << format("Got %lu instructions\n", Ops.size()));
  LOG(errs() << format("Tainted memory size %u\n", Memory.size()));
}

//===----------------------------------------------------------------------===//
// Server Methods
//===----------------------------------------------------------------------===//

json SymState::serveGetFrames(const json &Cmd) {
  std::optional<uint64_t> Lookup = dfsan_proto::parseGetFrames(Cmd);
  if (!Lookup) {
    return dfsan_proto::fail("Couldn't parse GetFrames message");
  }
  uint64_t ID = *Lookup;

  DEBUG_STR("[PARSER] Looking up frames for ID %llu\n", ID);

  // Instead of using a normal map (which according to the LLVM docs has subpar
  // performance characteristics) we store the ID -> List of Frames mapping as a
  // sorted vector of pairs (ID, FrameID). During parsing we just do blind
  // inserts and when we enter server mode is when we do the sorting so that we
  // only pay that cost once. So now we have to do the querying by hand on the
  // sorted (by Instruction/Argument ID) vector of pairs using a binary search,
  // which should be pretty "fast".
  auto Where = aListLookup(IDsToFrames, ID);
  if (Where == IDsToFrames.end()) {
    errs() << formatv("ERROR: Couldn't find ID {0} in IDsToFrames map\n", ID);
    return dfsan_proto::fail("ID not Found");
  }

  // We found the first pair <ID, FrameID>. Now collect all the other <ID, ... >
  // by traversing the sorted vector, until the ID changes.
  dfsan_proto::FrameList Frames;
  for (auto Match = Where; Match != IDsToFrames.end(); Match++) {
    if (Match->first != ID) {
      break;
    }
    Frames.push_back(Match->second);
  }

  return dfsan_proto::replyFrameList(Frames);
}

bool SymState::serveSetUpFrame(uint64_t FrameID) {
  // Instead of using a normal map (which according to the LLVM docs has subpar
  // performance characteristics) we store the FrameID -> FrameInfoPtr mapping
  // as a sorted vector of pairs (FrameID, FrameInfoPtr). The vector is sorted
  // in ascending order, so we can query it using a binary search.
  auto Where = aListLookup(AllFrames, FrameID);
  require_msg(Where != AllFrames.end(),
              formatv("ERROR: Couldn't find FrameID {0}\n", FrameID), false);

  // We should be clearing the stack frame after every command.
  assert(!numFrames() &&
         "StackFrame wasn't cleared after serving the last command");

  SmallVector<LoopFrameInfoPtr, 2> LoopFrames;
  FrameInfoPtr Frame = Where->second;

  // Iterate up the loop frames nesting stack, getting each in turn and adding it
  // to LoopFrames
  while(isa<LoopFrameInfo>(Frame.get())) {
    // Because you can't cast shared_ptrs
    LoopFrameInfoPtr LoopFrame = std::static_pointer_cast<LoopFrameInfo>(Frame);
    auto ParentEntry = aListLookup(AllFrames, LoopFrame->ParentID);
    const std::string msg =
        formatv("ERROR: Couldn't find ParentID {0} for original frame ID {1}\n",
                LoopFrame->ParentID, FrameID);
    require_msg(ParentEntry != AllFrames.end(), msg, false);

    LoopFrames.push_back(LoopFrame);
    Frame = ParentEntry->second;
  }

  assert(isa<StackFrameInfo>(Frame.get()) &&
         "Failed to add all loop frames to LoopFrames?");
  // We have added Loop Frames from inner-most first, and we need to reverse this
  std::reverse(LoopFrames.begin(), LoopFrames.end());
  // Take our stack frame, add the loop frames it should have, and we're good!
  StackFrameInfoPtr StackFrame = std::static_pointer_cast<StackFrameInfo>(Frame);
  StackFrame->LoopFrames = std::move(LoopFrames);
  pushFrame(StackFrame);

  return true;
}

json SymState::serveLookupExpr(const json &Cmd) {
  std::optional<dfsan_proto::Lookup> Lookup =
    dfsan_proto::parseLookupOpOrDepExpr(Cmd);
  if (!Lookup) {
    return dfsan_proto::fail("Couldn't parse LookupExprFor message");
  }

  DEBUG_STRV("[PARSER] Looking for ID {0} in OpsMap for Frame {1}\n", Lookup->ID,
             Lookup->FrameID);

  if (!serveSetUpFrame(Lookup->FrameID)) {
    return dfsan_proto::fail("Couldn't set up Frame");
  }

  // This will switch us to the appropriate module.
  Value *Val = getValueFromID(*this, Lookup->ID);
  std::optional<z3::expr> Expr = ExprWalker.lookupExprFor(Val);

  if (!Expr) {
    return dfsan_proto::replyExpression("");
  }

  return dfsan_proto::replyExpression(dfsan_util::exprToString(*Expr));
}

json SymState::serveLookupFallbackExpr(const json &Cmd) {
  std::optional<dfsan_proto::Lookup> Lookup =
    dfsan_proto::parseLookupOpOrDepExpr(Cmd);
  if (!Lookup) {
    return dfsan_proto::fail("Couldn't parse LookupFallbackExprFor message");
  }

  DEBUG_STRV("[PARSER] Looking for ID {0} in DepsMap for Frame {1}\n",
             Lookup->ID, Lookup->FrameID);

  if (!serveSetUpFrame(Lookup->FrameID)) {
    return dfsan_proto::fail("Couldn't set up Frame");
  }

  // This will switch us to the appropriate module.
  Value *Val = getValueFromID(*this, Lookup->ID);

 std::optional<z3::expr> Expr = ExprWalker.lookupFallbackExprFor(Val);

  if (!Expr) {
    return dfsan_proto::replyExpression("");
  }

  return dfsan_proto::replyExpression(dfsan_util::exprToString(*Expr));
}

// Server code heavily influenced by clangd's (see clangd/JSONRPCDispatcher.cpp)
void SymState::serve() {
  std::istream& In = std::cin;
  raw_ostream& Out = outs();

  // Set up the data structures that we'll need to serve requests. Sort the
  // IDsToFrames vector that we're using as map so we can do 'efficient' queries
  // on them. The AllFrames vector should be already sorted by virtue of how we
  // build it.
  std::sort(IDsToFrames.begin(), IDsToFrames.end());
  serveReset();

  DEBUG_STRV("Have {0} frames, {1} IDsToFrames\n",
             AllFrames.size(), IDsToFrames.size());

  LLVM_DEBUG(errs() << "Notifying client that we're ready to serve\n");

  // Notify the other end that we're ready to go
  Out << dfsan_proto::sendStatus().dump() << "\n";
  Out.flush();

  // Now wait for commands until stdin is closed or an error occurs
  while (In.good()) {
    VERBOSE(errs() << "[PARSER] Waiting for commands\n");

    // We're line oriented. All I/O are json strings (shouldn't have newlines in
    // them). If this becomes a problem, we can add an initial header (like
    // HTTP's Content-Length) which tells us how much json is coming in. In that
    // case we could just consider using JSONRPCDispatcher instead of
    // implementing our own thing.
    std::string Line;
    std::getline(In, Line);
    if (!In.good() && errno == EINTR) {
      In.clear();
      continue;
    }

    // Skip empty lines.
    StringRef LineRef(Line);
    if (LineRef.trim().empty())
      continue;

    // Allow YAML-style comments to make writing tests easier.
    if (LineRef.starts_with("#")) {
      VERBOSE(errs() << "[PARSER] Got a comment, ignoring: " << LineRef
                     << "\n");
      continue;
    }

    VERBOSE(errs() << "[PARSER] Got command " << Line << "\n");

    json Cmd = json::parse(Line);
    std::optional<dfsan_proto::RequestType> Request =
      dfsan_proto::getRequestType(Cmd);
    if (!Request) {
      // XXX: Should we die instead?
      continue;
    }
    json Reply;
    switch(*Request) {
      case dfsan_proto::RequestType::GetFrames:
        Reply = serveGetFrames(Cmd);
        break;

      case dfsan_proto::RequestType::LookupExprFor:
        Reply = serveLookupExpr(Cmd);
        break;

      case dfsan_proto::RequestType::LookupFallbackExprFor:
        Reply = serveLookupFallbackExpr(Cmd);
        break;
    }

    Out << Reply.dump() << "\n";
    Out.flush();

    // Cleanup the state for the next request
    serveReset();
  }
}

//===----------------------------------------------------------------------===//
// Destructor
//===----------------------------------------------------------------------===//

SymState::~SymState() {
  for (Op *o : Ops) {
    delete o;
  }
  for (Sink *S : Sinks) {
    delete S;
  }
}
