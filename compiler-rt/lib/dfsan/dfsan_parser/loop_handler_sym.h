//===-- loop_handler_sym.h ----------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Defines SymLoopHandler, a helper class which contains a number of methods
// to analyze loops. See each method for a description of what they do
//===----------------------------------------------------------------------===//


#ifndef LOOP_HANDLER_H
#define LOOP_HANDLER_H

#include <vector>

#include "llvm/Support/Error.h"

#include "dfsan/dfsan_utils/dfsan_proto.h"
#include "dfsan/dfsan_utils/dfsan_utils.h"
#include "dfsan/dfsan_utils/require.h"
#include "scev_to_expr.h"

namespace __dfsan {
class SymLoopHandlerImpl;
struct FrameInfo;
class Op;
class BranchOp;
class BoolBranchOp;

// Describes a loop-carried accumulator whose per-iteration step depends on a
// tainted branch (e.g. idx += is_escape ? 4 : 1).  Detected statically from
// the IR when SCEV fails on a loop exit edge.
struct AccumulatorInfo {
  // The branch instruction that selects the step each iteration.
  const llvm::BranchInst *ControlBranch;
  // Step value when the branch condition is true / false.
  int64_t StepTrue;
  int64_t StepFalse;
  // Initial value of the accumulator at loop entry.
  int64_t InitialValue;
  // The exit comparison predicate and bound.
  llvm::CmpInst::Predicate ExitPred;
  bool FalseToExit;
  int64_t Bound;
  // Width of the accumulator in bits.
  unsigned BitWidth;
  // Debug location from the exit comparison.
  const llvm::DILocation *ExitLoc;
  // Instruction ID from the exit comparison (for output metadata).
  uint64_t ExitInstrID;
};

// Tracks the running symbolic sum for an AccumulatorInfo during loop unrolling.
struct AccumulatorState {
  const AccumulatorInfo *Info;
  z3::expr RunningSum;

  AccumulatorState(const AccumulatorInfo *Info, z3::expr InitialExpr)
      : Info(Info), RunningSum(InitialExpr) {}
};

// Information necessary for a value-in-terms-of-a-loop expression
struct LoopSummarizedExpr {
  // The expression, in terms of numbers of loop iterations
  z3::expr Expr;
  // The maximum number of iterations each of the above loops in Expr will run for
  llvm::StringMap<z3::expr> LoopMaxExprs;
  // The outermost frame this expression is valid within (inclusive)
  FrameInfo *ValidWithin;

  LoopSummarizedExpr(z3::expr Expr, llvm::StringMap<z3::expr> &&LoopMaxExprs,
                FrameInfo *ValidWithin)
      : Expr(Expr), LoopMaxExprs(LoopMaxExprs), ValidWithin(ValidWithin) {}
};

// Helper class which handles loop analysis/info collection
class SymLoopHandler {
  friend struct SymState;
private:
 // Map the llvm loop object to the name of the loop when referenced in z3
 // expressions, and vice-versa
 std::map<const llvm::Loop *, std::string> LoopsToNames;
 llvm::StringMap<const llvm::Loop *> NamesToLoops;
 // Incremeted every time we see a loop so we have a unique ID
 uint64_t NextID;

 SymState *State = nullptr;

 // Detected accumulator patterns, keyed by loop.
 llvm::DenseMap<const llvm::Loop *,
                llvm::SmallVector<AccumulatorInfo, 1>> DetectedAccumulators;
 // Runtime accumulator states, keyed by loop.
 llvm::DenseMap<const llvm::Loop *,
                llvm::SmallVector<AccumulatorState, 1>> AccumulatorStates;
 // Given a list of dependencies, get the innermost loop which, when it starts a
 // new iteration, at least one of the dependencies will be invalidated
 llvm::Loop *getInnermostInvalidatingLoopFor(
     const llvm::SmallPtrSetImpl<llvm::Value *> &Deps);
 // Given a list of dependencies, get the outermost frame which doesn't allow any of those
 // dependencies to go stale. This ends up being the frame that corresponds to the
 // innermost invalidating loop for those dependencies
 FrameInfo *getOutermostValidFrameForDeps(
     const llvm::SmallPtrSetImpl<llvm::Value *> &Deps);

public:
  SymLoopHandler() : NextID(0) {}
  // get a z3 constant representing this loop
  llvm::StringRef getNameFor(const llvm::Loop *L);
  // given a name of the constant from above, get the loop associated with it
  const llvm::Loop *getLoopFromName(const llvm::StringRef Name) const;
  // Calculate the symbolic expression for the number of times L will run, given the current
  // state of the State, and save it in the correct frame
  void calculateIterationsFor(const llvm::Loop *L);
  // Lookup the symbolic expression for the number of times L will run, calculated by
  // calculateIterationsFor
  std::optional<ScevExpr> lookupIterationsFor(const llvm::Loop *L);
  // Given a Value, attempt to get an expression for it parameterized by the loops
  // it depends on. Fails if the Value does not depend on any loops or if the
  // relationship (or the loops) are unanalyzeable
  llvm::Expected<LoopSummarizedExpr> tryGetLoopInfo(llvm::Value *V);

  // Update accumulator states for a tainted branch observed during loop
  // unrolling.  Called from branch__process.
  void updateAccumulators(const llvm::BranchInst *Br, const z3::expr &CondExpr);

  // Emit synthetic overflow branches for all completed accumulators.
  // Called before output.
  void emitAccumulatorBranches(z3::context &Ctx,
                               std::vector<Op *> &Ops,
                               std::vector<BranchOp *> &CurrBranches);
};

} // namespace __dfsan

#endif  // LOOP_HANDLER_H
