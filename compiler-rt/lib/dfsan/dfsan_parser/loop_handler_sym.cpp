//===-- loop_handler_sym.cpp ----------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Implementation for loop_handler_sym.h
//===----------------------------------------------------------------------===//

#include "llvm/IR/PatternMatch.h"
#include "llvm/IR/Dominators.h"

#include "dfsan/dfsan_utils/dfsan_utils.h"
#include "dfsan/dfsan_utils/ir_utils.h"

#include "loop_handler_sym.h"
#include "dfsan_parse.h"
#include "dfsan_parse_sym.h"
#include "dfsan_parse_symstate.h"

using namespace llvm;
using namespace PatternMatch;
using namespace dfsan_util;

namespace __dfsan {
typedef std::pair<llvm::BasicBlock *, llvm::BasicBlock *> CfgEdge;

// Implements most of the functionality of SymLoopHandler in a location that
// importers of loop_handler_sym can't see/don't have to deal with
class SymLoopHandlerImpl {
public:
  SymLoopHandlerImpl(SymState &State, const Loop *L)
      : State(State), SE(State.getAnalysisInfo(L->getHeader()->getParent())->SE), L(L) {}
  void run();

  std::optional<ScevExpr> getMaxIterationsExpr();

  // Accumulator patterns detected during exit edge analysis.
  SmallVector<AccumulatorInfo, 1> DetectedAccums;

private:
  SymState &State;
  ScalarEvolution &SE;
  bool FalseToExit;
  const Loop *L;

  std::optional<ScevExpr> visit(Value *Cond);
  std::optional<ScevExpr> visitSingleCmp(ICmpInst *Cond);
  std::optional<ScevExpr> visitBinaryOperator(BinaryOperator *BO);
  std::optional<ScevExpr> visitSelectInst(SelectInst *SI);

  // Try to detect a variable-step accumulator pattern on a failed exit edge.
  std::optional<AccumulatorInfo> tryDetectAccumulator(ICmpInst *ExitCmp);
};

// The innermost invalidating loop (IIL) for a set of deps is the most-nested loop
// where, when a new iteration starts, at least one of the deps will be
// invalidated. Example:
/*
 * foo = rand()
 * for (int i = 0; i < 10; i++) { -- Loop 0
 *  bar = rand();
 *  for (int j = 0; j < 10; j++) { -- Loop 1
 *    baz = rand();
 *  }
 * }
 *
 * the IIL of baz is Loop 1 (because both loop 0 and loop 1's new iteration will
 *   invalidate baz)
 * the IIL of bar is Loop 0
 * the IIL of foo is None
 * the IIL of {bar, foo} is Loop 0
 */
// IIL is used to figure out the outermost valid frame for a set of deps
// If no IIL exists, returns nullptr
Loop *SymLoopHandler::getInnermostInvalidatingLoopFor(
    const SmallPtrSetImpl<Value *> &Deps) {
  require(Deps.size(), nullptr);
  SmallVector<Instruction *, 4> InstDeps;
  VERBOSE_LOOPS(errs() << "\tGetting innermost invalid loops for deps:\n");
  // InstDeps = [cast<Instruction>(Dep) for Dep in Dependencies where isa<Instruction>(Dep)]
  for(Value *Dep : Deps) {
    VERBOSE_LOOPS(errs() << "\t\t" << *Dep << "\n");
    if(Instruction *I = dyn_cast<Instruction>(Dep)){
      InstDeps.push_back(I);
    }
  }

  require(InstDeps.size(), nullptr);
  Function *F = InstDeps[0]->getFunction();
  LoopInfo &LI = State->getAnalysisInfo(F)->LI;

  // Find the dependency that is the deepest in the loop nest and start at its loop
  BasicBlock *Deepest = InstDeps[0]->getParent();
  for (Instruction *I : InstDeps) {
    if(LI.getLoopDepth(Deepest) < LI.getLoopDepth(I->getParent())){
      Deepest = I->getParent();
    }
  }
  return LI.getLoopFor(Deepest);
}

FrameInfo *SymLoopHandler::getOutermostValidFrameForDeps(
    const SmallPtrSetImpl<Value *> &Deps) {
  Loop *InnermostInvalidLoop = getInnermostInvalidatingLoopFor(Deps);
  if (InnermostInvalidLoop) {
    FrameInfo *F = State->getFrameForLoop(InnermostInvalidLoop);
    // getFrameForLoop returns nullptr if the loop's frame has been erased
    // (e.g. a sibling loop started after this one completed). Fall back to
    // the function stack frame in that case.
    return F ? F : State->getStackFrame();
  } else {
    return State->getStackFrame();
  }
}


void SymLoopHandler::calculateIterationsFor(const Loop *L) {
  // Loop iterations calculations are automagically dropped when they become
  // stale, so we only need to do this calculation if we don't have a
  // chached expression
  if(lookupIterationsFor(L)) {
    return;
  }

  SymLoopHandlerImpl SLH(*State, L);
  std::optional<ScevExpr> ItersExpr = SLH.getMaxIterationsExpr();
  require_void_msg(ItersExpr, "\tfailed to get Iters expr for loop "; LOOP_NAME(L));
  FrameInfo* Frame = getOutermostValidFrameForDeps(ItersExpr->Deps);
  Frame->Loops[L] = ItersExpr;
  incStat("TotalLoops");
  VERBOSE_LOOPS(errs() << "\t Final iterations expr for loop\n" << *L << "\n"
                       << ItersExpr->Expr.to_string() << "\n\n");

  // Transfer any detected accumulator patterns and initialize their states.
  if (!SLH.DetectedAccums.empty()) {
    auto &Infos = DetectedAccumulators[L];
    Infos = std::move(SLH.DetectedAccums);
    auto &States = AccumulatorStates[L];
    States.clear();
    for (const auto &Info : Infos) {
      z3::expr Init = State->Ctx.bv_val(Info.InitialValue, Info.BitWidth);
      States.emplace_back(&Info, Init);
    }
  }
}

std::optional<ScevExpr> SymLoopHandler::lookupIterationsFor(const Loop *L) {
  StackFrameInfo* StackFrame = State->getStackFrame();
  if(StackFrame->Loops.count(L)){
    return StackFrame->Loops[L];
  }

  for (LoopFrameInfoPtr Frame : StackFrame->LoopFrames) {
    if(Frame->Loops.count(L)){
      return Frame->Loops[L];
    }
  }

  return std::nullopt;
}

#define IS_PRED(Pred, type) Pred == CmpInst::Predicate::ICMP_##type

// Take a cmp instruction which is an exit condition from a given loop, and
// breat it into an invariant side and an induction variable side
static std::optional<std::pair<Value *, Value *>>
tryDeconstructCmp(const Loop *L, ScalarEvolution &SE, CmpInst *Cond) {
  Value *V1, *V2;
  CmpInst::Predicate Pred;
  require_msg(match(Cond, m_ICmp(Pred, m_Value(V1), m_Value(V2))),
              "Failed to match cmp", std::nullopt);

  // XXX?: For now, I assume that we don't have any infinite loops with
  // induction variables. In other words, if a loop has an induction variable,
  // we assume it is in the form (while i < W { i++ } or while i > W (i--)), and
  // not while(i > W { i++ }), which either won't enter or will loop forever
  Value *Invariant;
  Value *InductionVar;

  // Making sure we're not running into nonstrict predicates
  // XXX: We hit this in openssl. We think it's because the inline assembly in that
  // file is messing things up with the optimizer.
  if (IS_PRED(Pred, SGE) || IS_PRED(Pred, SLE) || IS_PRED(Pred, UGE) ||
      IS_PRED(Pred, ULE)) {
    WARN({
        errs() << "Found unsupported non-strict predicate in loop. Instruction is: " << *Cond << "\n";
    });
    return std::nullopt;
  }

  // XXX: Support loops which don't have an invariant
  if (L->isLoopInvariant(V2) && SE.isSCEVable(V1->getType())) {
    Invariant = V2;
    InductionVar = V1;
  } else if (L->isLoopInvariant(V1) && SE.isSCEVable(V2->getType())) {
    Invariant = V1;
    InductionVar = V2;
  } else {
    DEBUG_RAW("\tCould not get invariant/scev combo\n");
    VERBOSE_IR(errs() << "\t\tV1 = " << *V1 << "\n");
    VERBOSE_IR(errs() << "\t\tV2 = " << *V2 << "\n");
    // XXX: For now, only support one side fully invariant, one side scev
    return std::nullopt;
  }

  return std::make_pair(Invariant, InductionVar);
}

// Get the maximum number of iterations L will run for. Basically works as
// follows: For each loop exiting edge, assume its exit condition is a cmp with
// one side invariant, I, and one side an addrec, ARE, that depends on L. In
// that case, the number of iterations the loop can make before exiting through
// that exit are (I - ARE.start)/ARE.change-per-loop + 1 <because ARE.start is
// the value at the end of the first iteration> + <0 or 1, depending on the
// predicate of the cmp>.
//
// We take the minimum of all of them (because if we exit from any exit, the
// loop ends) to get our answer. If any of our assumptions are violated, we
// give up and return None

std::optional<ScevExpr> SymLoopHandlerImpl::getMaxIterationsExpr() {
  SmallVector<CfgEdge, 2> ExitingEdges;
  L->getExitEdges(ExitingEdges);

  bool first = true;

  z3::expr Expr(State.Ctx);
  ExprDeps Deps;
  LoopNames Loops;

  for(const CfgEdge &E : ExitingEdges) {
    const BasicBlock *InLoop = E.first;
    const BasicBlock *OutOfLoop = E.second;
    const Instruction *TI = InLoop->getTerminator();
    // XXX: If some loop exit blocks aren't conditionals, we should
    // trace up the blocks until we run into a conditional
    release_assert(TI->getNumSuccessors() > 1, "Loop exit is unconditional?");

    Value *Cond;
    BasicBlock *TrueBlock, *FalseBlock;

    require_stat(match(TI, m_Br(m_Value(Cond), TrueBlock, FalseBlock)),
                 "Non-Branch Loops", std::nullopt);

    assert((TrueBlock == OutOfLoop || FalseBlock == OutOfLoop) &&
           "Neither block is loop exit?");
    FalseToExit = FalseBlock == OutOfLoop;

    std::optional<ScevExpr> CondExpr = ensureBvScev(State.Ctx, visit(Cond));

    if (!CondExpr) {
      incStat("Loop Visitor Failed");
      // Check if the failed exit edge is a variable-step accumulator pattern.
      if (auto *ICmp = dyn_cast<ICmpInst>(Cond)) {
        if (auto Accum = tryDetectAccumulator(ICmp)) {
          Accum->FalseToExit = FalseToExit;
          DetectedAccums.push_back(std::move(*Accum));
          VERBOSE_LOOPS(errs() << "\tDetected accumulator pattern on failed "
                               << "exit edge\n");
        }
      }
      continue;
    }
    if(first) {
      first = false;
      Expr = CondExpr->Expr;
    } else {
      // Each CondExpr is the amount of times the loop will execute before
      // exiting via that conditional, so...
      uint32_t ExprSz = Expr.get_sort().bv_size();
      uint32_t CondExprSz = CondExpr->Expr.get_sort().bv_size();
      if(ExprSz > CondExprSz){
        CondExpr->Expr = z3::zext(CondExpr->Expr, ExprSz - CondExprSz);
      } else if (CondExprSz > ExprSz) {
        Expr = z3::zext(Expr, CondExprSz - ExprSz);
      }

      Expr = extra_z3::min(Expr, CondExpr->Expr);
    }

    Deps = mergeSet(Deps, CondExpr->Deps);
    Loops = mergeSet(Loops, CondExpr->Loops);
  }

  if (first)
    return std::nullopt;

  // Because negative loop iterations are nonsensical
  uint64_t Sz = Expr.get_sort().bv_size();
  z3::expr Zero = State.Ctx.bv_val(0, Sz);
  return ScevExpr(extra_z3::max(Expr, Zero), std::move(Deps), std::move(Loops));
}

std::optional<ScevExpr> SymLoopHandlerImpl::visit(Value *Cond) {
  if(ICmpInst *ICmp = dyn_cast<ICmpInst>(Cond)) {
    return visitSingleCmp(ICmp);
  }

  if(BinaryOperator *BO = dyn_cast<BinaryOperator>(Cond)) {
    return visitBinaryOperator(BO);
  }

  if(SelectInst *SI = dyn_cast<SelectInst>(Cond)) {
    return visitSelectInst(SI);
  }

  incStat("Unhandled Condition");
  DEBUG_RAW("unhandled condition type: " << *Cond << "\n");
  return std::nullopt;
}


std::optional<ScevExpr> SymLoopHandlerImpl::visitSelectInst(SelectInst *SI) {
  Value *V1, *V2;

  require_msg(FalseToExit, "Figure out FalseToExit=False for selects", std::nullopt);

  ScevExprMergeFn fn;
  if(match(SI, m_Select(m_Value(V1), m_Value(V2), m_Zero()))) {
    fn = [](z3::expr LHS, z3::expr RHS) { return extra_z3::min(LHS, RHS); };
  } else if (match(SI, m_Select(m_Value(V1), m_One(), m_Value(V2)))){
    // select(cond, true, cond2) is the OR pattern: loop exits only when BOTH
    // conditions fail, so trip count is the max of the two individual counts.
    fn = [](z3::expr LHS, z3::expr RHS) { return extra_z3::max(LHS, RHS); };
  } else {
    incStat("Unhandled Loop Select");
    DEBUG_RAW("We only handle a subset of select patterns. Fix this");
    return std::nullopt;
  }

  std::optional<ScevExpr> E1 = visit(V1);
  std::optional<ScevExpr> E2 = visit(V2);
  if (!E1 || !E2) {
    return std::nullopt;
  }

  // The returned expressions for different sides of the binOp can be different sizes
  std::tie(E1->Expr, E2->Expr) = extra_z3::cast_up(E1->Expr, E2->Expr);

  return ScevExpr::mergeExprs(fn, std::move(*E1), std::move(*E2));
}

std::optional<ScevExpr> SymLoopHandlerImpl::visitBinaryOperator(BinaryOperator *BO) {
  Value *Cond1, *Cond2;
  bool Or;
  if(match(BO, m_Or(m_Value(Cond1), m_Value(Cond2)))) {
    Or = true;
  } else if(match(BO, m_And(m_Value(Cond1), m_Value(Cond2)))) {
    Or = false;
  } else {
    incStat("Unhandled Binary Operator");
    DEBUG_RAW("Only handle binary conditionals with are || and &&.\n");
    return std::nullopt;
  }

  std::optional<ScevExpr> RHS = visit(Cond1);
  std::optional<ScevExpr> LHS = visit(Cond2);
  if(!RHS || !LHS) {
    return std::nullopt;
  }

  // The returned expressions for different sides of the binOp can be different sizes
  std::tie(LHS->Expr, RHS->Expr) = extra_z3::cast_up(LHS->Expr, RHS->Expr);

  ScevExprMergeFn merge;
  if(Or == FalseToExit) {
    merge = [](z3::expr LHS, z3::expr RHS) { return extra_z3::max(LHS, RHS); };
  } else {
    merge = [](z3::expr LHS, z3::expr RHS) { return extra_z3::min(LHS, RHS); };
  }

  return ScevExpr::mergeExprs(merge, std::move(*LHS), std::move(*RHS));
}

std::optional<ScevExpr> SymLoopHandlerImpl::visitSingleCmp(ICmpInst *Cond) {
  VERBOSE_LOOPS(errs() << "\tVisiting single cmp: " << *Cond << "\n");
  Value *Invariant;
  Value *InductionVar;
  auto CmpDec = tryDeconstructCmp(L, SE, Cond);
  require_msg(CmpDec, "\tFailed to deconstruct cmp\n", std::nullopt);
  std::tie(Invariant, InductionVar) = *CmpDec;
  VERBOSE_LOOPS(errs() << "\tInvariant value: " << *Invariant << "\n");

  const SCEVAddRecExpr *ARE = dyn_cast<const SCEVAddRecExpr>(SE.getSCEV(InductionVar));
  require_msg(ARE, "\tFailed to get AddRec\n", std::nullopt);

  VERBOSE_LOOPS(errs() << "\tAddRec for induction var: " << *ARE << "\n");
  require_msg(ARE->getLoop() == L,
              "AddRec not based on the loop we're looking at", std::nullopt);

  // If we exit when the predicate is unsatisfied, and the predicate
  // is ==, and we know one of the values changes and one is constant,
  // then the loop can only go once. The converse also holds.
  CmpInst::Predicate Pred = Cond->getPredicate();
  if((Pred == CmpInst::Predicate::ICMP_EQ && FalseToExit) ||
     (Pred == CmpInst::Predicate::ICMP_NE && !FalseToExit)) {
    z3::expr One = State.Ctx.bv_val(1, getWidth(ARE->getType()));
    return ScevExpr(One);
  }

  const SCEV *RecSCEV = ARE->getStepRecurrence(SE);
  std::optional<ScevExpr> StartExpr = ensureBvScev(State.Ctx, State.getExprForScev(ARE->getStart()));

  std::optional<ScevExpr> IncExpr = ensureBvScev(State.Ctx, State.getExprForScev(RecSCEV));

  require_msg(StartExpr && IncExpr,
              "Failed to get StartExpr or IncExpr", std::nullopt);

  // FailOK=true: the invariant may be an LCSSA phi that was never tainted at
  // runtime (e.g. a pointer derived from a heap allocation). In that case no
  // expression exists and we cannot model the loop bound — require_msg below
  // returns nullopt, which propagates up and drops this iteration count
  // calculation gracefully.
  std::optional<z3::expr> EndZ3 = ensureBv(State.Ctx, State.getExprFor(Invariant, ExprType::base, /*FailOK=*/true));

  require_msg(EndZ3, "Failed to get EndZ3", std::nullopt);

  VERBOSE_LOOPS(errs() << "\tInvariant z3: " << EndZ3->to_string() << "\n"
		       << "\tStart Z3 Max: " << StartExpr->Expr.to_string() << "\n"
                       << "\tRec Z3: " << IncExpr->Expr.to_string() << "\n");

  // Note that tripCount is the number of times the backedge is taken,
  // not the number of times the loop body has run (add 1 to get total
  // number of runs)

  z3::expr TripCount = (*EndZ3 - StartExpr->Expr);
  if(!RecSCEV->isOne()) {
    TripCount = TripCount / IncExpr->Expr;
  }

  z3::expr NumIters = TripCount + 1;

  // We already know that it's not an 'or-equal-to' from TryDeconstructCmp
  if (IS_PRED(Pred, SGT) || IS_PRED(Pred, SLT) || IS_PRED(Pred, UGT) ||
      IS_PRED(Pred, ULT)) {
    if (!FalseToExit) {
      // If we exit when true, we assume the predicate starts false,
      // or else the loop will never run.
      // Since our predicate is strict, we won't exit until one iteration
      // *after* the two sides are equal, so add one to what we calculated

      NumIters = NumIters + 1;
    }
  } else if (Pred != CmpInst::Predicate::ICMP_NE &&
	     Pred != CmpInst::Predicate::ICMP_EQ) {
    errs() << "Message number: " << MessageCount << "\n";
    FATAL_ERR("Found strange pred \n" << *Cond << "\n");
    exit(EXIT_FAILURE);
  }

  ExprDeps Deps = mergeSet(StartExpr->Deps, IncExpr->Deps);
  Deps.insert(Invariant);

  LoopNames Loops = mergeSet(StartExpr->Loops, IncExpr->Loops);
  VERBOSE_LOOPS(errs() << "\tNumIters from cmp " << *Cond << " is " << NumIters.to_string() << "\n\n");
  return ScevExpr(NumIters, std::move(Deps), std::move(Loops));
}

// Detect a variable-step accumulator pattern on a loop exit comparison.
//
// Pattern:
//   loop_phi = phi [init, preheader], [merge_phi, backedge]
//   merge_phi = phi [add(loop_phi, step_A), block_A], [add(loop_phi, step_B), block_B]
//   exit_cmp  = icmp <pred> merge_phi, <bound>
//   br i1 <tainted_cond>, label block_A, label block_B
//
// The branch that selects block_A vs block_B must be tainted.
std::optional<AccumulatorInfo>
SymLoopHandlerImpl::tryDetectAccumulator(ICmpInst *ExitCmp) {
  Value *V1 = ExitCmp->getOperand(0);
  Value *V2 = ExitCmp->getOperand(1);
  CmpInst::Predicate Pred = ExitCmp->getPredicate();

  // One side must be a loop-variant value, the other a loop-invariant constant.
  ConstantInt *BoundCI = nullptr;
  Value *AccumVal = nullptr;

  if (auto *C = dyn_cast<ConstantInt>(V2)) {
    AccumVal = V1; BoundCI = C;
  } else if (auto *C = dyn_cast<ConstantInt>(V1)) {
    AccumVal = V2; BoundCI = C;
    Pred = CmpInst::getSwappedPredicate(Pred);
  }
  if (!AccumVal || !BoundCI)
    return std::nullopt;

  // Two forms are matched:
  //
  // Form 1 (unfactored): The exit comparison operand is a MergePHI with
  // two incoming add(LoopPHI, constant) values from different blocks.
  //   MergePHI = phi [add(LoopPHI, C1), BB1], [add(LoopPHI, C2), BB2]
  //   icmp pred MergePHI, Bound
  //
  // Form 2 (factored): LLVM has factored out the common add, producing
  // add(LoopPHI, StepPHI) where StepPHI selects between two constants.
  //   StepPHI = phi [C1, BB1], [C2, BB2]
  //   AddInst = add(LoopPHI, StepPHI)
  //   icmp pred AddInst, Bound

  llvm::PHINode *LoopPHI = nullptr;
  int64_t Steps[2] = {};
  BasicBlock *IncomingBlocks[2] = {};
  Value *BackedgeVal = nullptr;  // What the LoopPHI receives on the backedge.

  if (auto *MergePHI = dyn_cast<llvm::PHINode>(AccumVal)) {
    // Form 1: AccumVal is a PHI with 2 incoming add(LoopPHI, const).
    if (MergePHI->getNumIncomingValues() != 2)
      return std::nullopt;

    for (unsigned I = 0; I < 2; ++I) {
      Value *Inc = MergePHI->getIncomingValue(I);
      IncomingBlocks[I] = MergePHI->getIncomingBlock(I);
      if (!L->contains(IncomingBlocks[I]))
        return std::nullopt;

      Value *Base = nullptr;
      ConstantInt *StepCI = nullptr;
      if (match(Inc, m_Add(m_Value(Base), m_ConstantInt(StepCI)))) {
        // ok
      } else if (match(Inc, m_Add(m_ConstantInt(StepCI), m_Value(Base)))) {
        // ok (commuted)
      } else {
        return std::nullopt;
      }

      auto *BasePHI = dyn_cast<llvm::PHINode>(Base);
      if (!BasePHI)
        return std::nullopt;

      if (!LoopPHI) {
        LoopPHI = BasePHI;
      } else if (LoopPHI != BasePHI) {
        return std::nullopt;
      }

      Steps[I] = StepCI->getSExtValue();
    }
    BackedgeVal = MergePHI;
  } else {
    // Form 2: AccumVal is add(LoopPHI, StepPHI).
    Value *AddLHS = nullptr;
    Value *AddRHS = nullptr;
    if (!match(AccumVal, m_Add(m_Value(AddLHS), m_Value(AddRHS))))
      return std::nullopt;

    // One operand should be a loop-carried PHI, the other a step PHI.
    llvm::PHINode *CandLoopPHI = nullptr;
    llvm::PHINode *StepPHI = nullptr;

    auto *P1 = dyn_cast<llvm::PHINode>(AddLHS);
    auto *P2 = dyn_cast<llvm::PHINode>(AddRHS);
    if (P1 && P2) {
      // Both are PHIs — determine which is the loop-carried one by checking
      // which has a preheader incoming value.
      for (unsigned I = 0; I < P1->getNumIncomingValues(); ++I) {
        if (!L->contains(P1->getIncomingBlock(I))) {
          CandLoopPHI = P1; StepPHI = P2; break;
        }
      }
      if (!CandLoopPHI) {
        CandLoopPHI = P2; StepPHI = P1;
      }
    } else if (P1) {
      CandLoopPHI = P1;
      StepPHI = dyn_cast<llvm::PHINode>(AddRHS);
    } else if (P2) {
      CandLoopPHI = P2;
      StepPHI = dyn_cast<llvm::PHINode>(AddLHS);
    }

    if (!CandLoopPHI || !StepPHI)
      return std::nullopt;
    if (StepPHI->getNumIncomingValues() != 2)
      return std::nullopt;

    // StepPHI must have constant incoming values from in-loop blocks.
    for (unsigned I = 0; I < 2; ++I) {
      IncomingBlocks[I] = StepPHI->getIncomingBlock(I);
      if (!L->contains(IncomingBlocks[I]))
        return std::nullopt;
      auto *CI = dyn_cast<ConstantInt>(StepPHI->getIncomingValue(I));
      if (!CI)
        return std::nullopt;
      Steps[I] = CI->getSExtValue();
    }

    LoopPHI = CandLoopPHI;
    BackedgeVal = cast<Value>(
        cast<Instruction>(AccumVal));  // The add instruction itself.
  }

  // LoopPHI must be a proper loop-carried PHI with an initial constant value.
  if (LoopPHI->getNumIncomingValues() != 2)
    return std::nullopt;

  int64_t InitVal = 0;
  bool FoundInit = false;
  for (unsigned I = 0; I < 2; ++I) {
    BasicBlock *BB = LoopPHI->getIncomingBlock(I);
    if (!L->contains(BB)) {
      // Preheader edge — should be a constant.
      if (auto *CI = dyn_cast<ConstantInt>(LoopPHI->getIncomingValue(I))) {
        InitVal = CI->getSExtValue();
        FoundInit = true;
      } else {
        return std::nullopt;
      }
    } else {
      // Backedge — should feed back through the accumulator value.
      if (LoopPHI->getIncomingValue(I) != BackedgeVal)
        return std::nullopt;
    }
  }
  if (!FoundInit)
    return std::nullopt;

  // Find the branch that controls which incoming block is taken.
  // Look for: br i1 %cond, label IncomingBlocks[0], label IncomingBlocks[1]
  // or the reverse.
  const BranchInst *ControlBranch = nullptr;
  int64_t StepTrue = 0, StepFalse = 0;

  // Check all branch instructions in the loop that have both incoming blocks
  // as (direct or indirect) successors.
  for (BasicBlock *BB : L->blocks()) {
    auto *BI = dyn_cast<BranchInst>(BB->getTerminator());
    if (!BI || !BI->isConditional())
      continue;

    BasicBlock *TrueSucc = BI->getSuccessor(0);
    BasicBlock *FalseSucc = BI->getSuccessor(1);

    if (TrueSucc == IncomingBlocks[0] && FalseSucc == IncomingBlocks[1]) {
      ControlBranch = BI;
      StepTrue = Steps[0];
      StepFalse = Steps[1];
      break;
    }
    if (TrueSucc == IncomingBlocks[1] && FalseSucc == IncomingBlocks[0]) {
      ControlBranch = BI;
      StepTrue = Steps[1];
      StepFalse = Steps[0];
      break;
    }
  }

  if (!ControlBranch)
    return std::nullopt;

  // The branch condition must be tainted (has a dfsan shadow) for this pattern
  // to be useful.  We verify this by checking that the condition has a
  // dfsan.id — untainted conditions wouldn't be logged at runtime.
  if (auto *CondInst = dyn_cast<Instruction>(ControlBranch->getCondition())) {
    if (!CondInst->getMetadata("dfsan.id"))
      return std::nullopt;
  }

  VERBOSE_LOOPS(errs() << "\tAccumulator: init=" << InitVal
                       << " step_true=" << StepTrue
                       << " step_false=" << StepFalse
                       << " bound=" << BoundCI->getSExtValue()
                       << " pred=" << CmpInst::getPredicateName(Pred) << "\n");

  AccumulatorInfo Info;
  Info.ControlBranch = ControlBranch;
  Info.StepTrue = StepTrue;
  Info.StepFalse = StepFalse;
  Info.InitialValue = InitVal;
  Info.ExitPred = Pred;
  Info.Bound = BoundCI->getSExtValue();
  Info.BitWidth = AccumVal->getType()->getIntegerBitWidth();
  Info.ExitLoc = ExitCmp->getDebugLoc().get();
  Info.ExitInstrID = dfsan_util::getInstructionID(ExitCmp);
  return Info;
}

void SymLoopHandler::updateAccumulators(const BranchInst *Br,
                                        const z3::expr &CondExpr) {
  for (auto &[Loop, States] : AccumulatorStates) {
    for (auto &AS : States) {
      if (AS.Info->ControlBranch != Br)
        continue;
      z3::expr StepT = State->Ctx.bv_val(AS.Info->StepTrue, AS.Info->BitWidth);
      z3::expr StepF = State->Ctx.bv_val(AS.Info->StepFalse, AS.Info->BitWidth);
      z3::expr Step = z3::ite(CondExpr, StepT, StepF);
      AS.RunningSum = AS.RunningSum + Step;
    }
  }
}

void SymLoopHandler::emitAccumulatorBranches(
    z3::context &Ctx, std::vector<Op *> &Ops,
    std::vector<BranchOp *> &CurrBranches) {
  for (auto &[Loop, States] : AccumulatorStates) {
    for (auto &AS : States) {
      z3::expr BoundExpr = Ctx.bv_val(AS.Info->Bound, AS.Info->BitWidth);
      z3::expr Acc = AS.RunningSum;

      // Build the exit condition.  The original code checks something like
      // `idx < BUF_SIZE` and continues the loop when true.  An overflow
      // happens when the negation holds (e.g. `idx >= BUF_SIZE`).
      //
      // We want to express the overflow condition: the negation of the exit
      // check (which kept the loop going).
      z3::expr OverflowCond(Ctx);
      CmpInst::Predicate Pred = AS.Info->ExitPred;
      bool FTE = AS.Info->FalseToExit;

      // The exit edge fires when: FalseToExit means the false branch exits,
      // so the loop CONTINUES when the predicate is TRUE.
      // The overflow (exit fires) happens when the predicate is FALSE.
      // We want to express when the exit WOULD fire, which is the negation
      // of the loop-continue condition.
      if (FTE) {
        // Loop continues when pred is true, exits when pred is false.
        // Overflow condition = NOT(pred), i.e., the negated predicate.
        Pred = CmpInst::getInversePredicate(Pred);
      }
      // Now Pred represents the overflow condition: Acc <Pred> Bound.

      switch (Pred) {
      case CmpInst::ICMP_SGE: OverflowCond = (Acc >= BoundExpr); break;
      case CmpInst::ICMP_SGT: OverflowCond = (Acc > BoundExpr); break;
      case CmpInst::ICMP_SLE: OverflowCond = (Acc <= BoundExpr); break;
      case CmpInst::ICMP_SLT: OverflowCond = (Acc < BoundExpr); break;
      case CmpInst::ICMP_UGE: OverflowCond = z3::uge(Acc, BoundExpr); break;
      case CmpInst::ICMP_UGT: OverflowCond = z3::ugt(Acc, BoundExpr); break;
      case CmpInst::ICMP_ULE: OverflowCond = z3::ule(Acc, BoundExpr); break;
      case CmpInst::ICMP_ULT: OverflowCond = z3::ult(Acc, BoundExpr); break;
      case CmpInst::ICMP_EQ:  OverflowCond = (Acc == BoundExpr); break;
      case CmpInst::ICMP_NE:  OverflowCond = (Acc != BoundExpr); break;
      default: continue;
      }

      // CondValue=false: in the concrete run the overflow did NOT happen.
      auto *TheBranch = new BoolBranchOp(AS.Info->ExitInstrID, OverflowCond,
                                         false, AS.Info->ExitLoc);
      Ops.push_back(TheBranch);
      CurrBranches.push_back(TheBranch);
      VERBOSE_LOOPS(errs() << "\tEmitted accumulator overflow branch: "
                           << OverflowCond.to_string() << "\n");
    }
  }
}

StringRef SymLoopHandler::getNameFor(const Loop *L) {
  if (!LoopsToNames.count(L)) {
    std::string Name = formatv("**loop_{0}**", NextID);
    LoopsToNames.emplace(L, Name);
    NamesToLoops[Name] = L;
    NextID++;
  }

  return LoopsToNames.at(L);
}

const Loop *SymLoopHandler::getLoopFromName(const StringRef Name) const {
  auto Entry = NamesToLoops.find(Name);
  release_assert(Entry != NamesToLoops.end(),
                 formatv("Asking for a loop with a name ({0}) that doesn't exist\n", Name));
  return Entry->second;
}

// Copied from DataflowSanitizer. Eventually we should have a shared
// code repo between them
static bool containsAddRec(const SCEV *S) {
  class AddRecFinderVisitor {
  public:
    bool HasAddRec = false;
    // return false means don't follow this node
    bool follow(const SCEV *S) {
      if (isa<SCEVAddRecExpr>(S)) {
        HasAddRec = true;
        return false;
      }
      return true;
    }
    // return true if we want to abort the search early.
    bool isDone() { return HasAddRec; }
  };

  AddRecFinderVisitor Visitor;
  visitAll(S, Visitor);
  return Visitor.HasAddRec;
}

Expected<LoopSummarizedExpr> SymLoopHandler::tryGetLoopInfo(Value *V) {
  require(DoLoops, str_err("DoLoops = False"));
  require(isa<Instruction>(V), str_err("Not Instruction"));
  ScalarEvolution &SE =
      State->getAnalysisInfo(cast<Instruction>(V)->getFunction())->SE;
  const SCEV *Scev = SE.getSCEV(V);
  require_stat(Scev, "Unscevable Loop Sink", str_err("Unscevable Value"));
  require(containsAddRec(Scev), str_err("Scev is not an addrec"))
  std::optional<ScevExpr> VExpr = State->getExprForScev(Scev);
  require_msg(VExpr, "Failed to get VExpr\n",str_err("Failed to get VExpr."));

  StringMap<z3::expr> LoopMaxExprs;
  for(StringRef Name : VExpr->Loops) {
    VERBOSE_LOOPS(errs() << "\tRelies on loop " << Name << "\n");
    const Loop *L = getLoopFromName(Name);
    std::optional<ScevExpr> Max = lookupIterationsFor(L);
    require_stat(Max, "Loop Sink With Bad Loop", str_err("Unanlyzeable Loop"));
    LoopMaxExprs.try_emplace(Name, Max->Expr);
  }

  assert(VExpr->Expr.is_bv() && "Non-bv loop expr?");

  VERBOSE_LOOPS(errs() << "Scev is " << *Scev << "\n");
  FrameInfo* Frame = getOutermostValidFrameForDeps(VExpr->Deps);
  return LoopSummarizedExpr(VExpr->Expr, std::move(LoopMaxExprs), Frame);
}

} // namespace __dfsan
