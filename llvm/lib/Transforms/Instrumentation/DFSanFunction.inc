//===- DFSanFunction.inc - DFSan function instrumentation ----------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
/// \file
/// This file implements DFSanFunction methods for logging and SCEV analysis.
///
/// The implementations are separated from the class definition to improve
/// code organization while maintaining access to DFSanFunction internals.
//
//===----------------------------------------------------------------------===//

//===- DFSanFunction.inc - DFSan function method implementations ---------===//
//
// This file contains the implementations of DFSanFunction logging and SCEV
// methods. It is meant to be included in DataFlowSanitizer.cpp after the
// DFSanFunction class definition.
//
//===----------------------------------------------------------------------===//

// Note: This file is included inside DataFlowSanitizer.cpp which already has
// "using namespace llvm;" and DEBUG_TYPE defined, so we don't repeat them here.

inline Value *DFSanFunction::operandIDToVal(uint64_t OperandID) {
  if (OperandID) {
    return ConstantInt::get(DFS.Int64Type, OperandID);
  } else {
    return DFS.NoOperandID;
  }
}

inline uint64_t DFSanFunction::getFunctionIDBase() {
  assert(FnID < (1 << 20) && "FnId > 20 bits?");
  return (uint64_t)(DFS.ModuleLogID) << 28 | (FnID << 8);
}

Value *DFSanFunction::getFunctionID() {
  uint64_t ID = ID_FUNCTION | getFunctionIDBase();
  return ConstantInt::get(DFS.Int64Type, ID);
}

// Returns a Value* representing the log ID for the passed operand.
// If no log ID is found or something else goes wrong, returns NoOperandID.
Value *DFSanFunction::getOperandID(Value *Op) {
  LLVM_DEBUG(errs() << "\tLooking for operand ID for '" << *Op << "'\n");

  static DenseMap<Argument *, Value *> ArgsToLoads;
  Value *OperandID;
  uint64_t OperandIDVal;

  if (isa<Constant>(Op)) {
    return DFS.NoOperandID;
  }

  if (LoadInst *LI = dyn_cast<LoadInst>(Op)) {
    if (AllocaInst *SrcAlloca = dyn_cast<AllocaInst>(LI->getPointerOperand())) {
      LLVM_DEBUG(errs() << "\tOperand is a load from an alloca, checking if "
                           "we used it to store a function argument\n");
      if (AllocasForArgs.count(SrcAlloca)) {
        Op = AllocasForArgs[SrcAlloca];
        LLVM_DEBUG(errs() << "\tIt is, replacing operand with arg " << *Op
                          << "\n");
      }
    }
  }

  if (Instruction *IOp = dyn_cast<Instruction>(Op)) {
    LLVM_DEBUG(errs() << "\tIt's an instruction\n");
    // See if we already logged the operand instruction. If not, recurse.
    if (DFS.LoggedInstructions.count(IOp)) {
      OperandIDVal = DFS.LoggedInstructions[IOp];
    } else {
      OperandIDVal = assignIDTo(IOp);
      LLVM_DEBUG(errs() << "\tAssigning ID " << OperandIDVal << " to operand "
                        << *IOp << "\n");
    }
    OperandID = operandIDToVal(OperandIDVal);
  } else if (Argument *Arg = dyn_cast<Argument>(Op)) {
    // Get Argument ID
    assert(Arg->getArgNo() < (1 << 8) && "ArgNo > 8 bits?");

    uint64_t ID = ID_ARG | getFunctionIDBase() | Arg->getArgNo();

    OperandID = operandIDToVal(ID);
    // If we are getting the ID of an argument, we almost certainly
    // want to log it
    ArgsToLog.insert(Arg);
  } else if (GlobalVariable *G = dyn_cast<GlobalVariable>(Op)) {
    LLVM_DEBUG(errs() << "Function called with global" << *G << "\n");
    assert(DFS.LoggedGlobals.count(G) && "Calling a function with a global "
                                         "as an argument, but the global"
                                         "is unlogged\n");

    OperandID = operandIDToVal(DFS.LoggedGlobals[G]);
  } else {
    OperandID = DFS.NoOperandID;
  }

  return OperandID;
}

// Gets the runtime ID of an argument by loading from the
// TLS variables. If a load for the given argument already
// exists, just returns it. Otherwise creates a new one
LoadInst *DFSanFunction::getArgumentRuntimeID(Argument *Arg) {
  static DenseMap<Argument *, LoadInst *> ArgsToLoads;

  auto Entry = ArgsToLoads.find(Arg);
  if (Entry != ArgsToLoads.end()) {
    return Entry->second;
  }

  LLVM_DEBUG(errs() << "\tOperand is argument #" << Arg->getArgNo() << "\n");
  assert(DFS.ArgIDTLS && "No TLS variable set up for passing argument IDs");

  IRBuilder<> IRB(&*F->getEntryBlock().begin());
  Value *TLSPos = IRB.CreateConstGEP2_64(DFS.ArgIDTLSTy, DFS.ArgIDTLS, 0,
                                         Arg->getArgNo());
  LoadInst *OperandID = IRB.CreateLoad(DFS.Int64Type, TLSPos);
  ArgsToLoads.insert(std::make_pair(Arg, OperandID));

  LLVM_DEBUG(errs() << "\tArgument will be loaded using " << *OperandID
                    << "\n");

  return OperandID;
}

// Assigns a Log ID to the passed Instruction.
//
// The passed Instruction is assumed to not have a Log ID already (we will
// assert otherwise).
uint64_t DFSanFunction::assignIDTo(Instruction *I) {
  assert(!DFS.LoggedInstructions.count(I));

  unsigned InstrID = ++DFS.nextLoggedID;

  // Mix type (INST), module ID, and instruction ID into a single 64-bit ID.
  uint64_t ID = ID_INST | ((uint64_t)DFS.ModuleLogID << 28) | InstrID;

  MDNode *IDNode =
      MDNode::get(*DFS.Ctx, MDString::get(*DFS.Ctx, std::to_string(ID)));
  I->setMetadata("dfsan.id", IDNode);

  DFS.LoggedInstructions[I] = ID;

  return ID;
}

// Assigns an ID for the passed instruction, and converts it to a
// Value which has the type Constant-Int64.
Value *DFSanFunction::getIDFor(Instruction *I) {
  uint64_t ID = assignIDTo(I);
  Value *ValID = ConstantInt::get(DFS.Int64Type, ID);
  return ValID;
}

void DFSanFunction::logMarkedArguments() {
  // XXX: We don't support varArgs yet for argument logging
  if (F->isVarArg()) {
    DEBUG_WITH_TYPE("DFSAN_FIXME",
      errs() << "\tFIXME: We don't log vararg arguments\n");
  }

  if (IsNativeABI) {
    DEBUG_WITH_TYPE("DFSAN_FIXME", errs()
                                       << "\tNot sure how to log arguments of "
                                          "fn with IsNativeABI = true\n");
    return;
  }

  for (Argument *Arg : ArgsToLog) {
    // Get ID and runtime ID
    LoadInst *RuntimeID = getArgumentRuntimeID(Arg);
    Value *ID = getOperandID(Arg);

    // Get Runtime Value
    IRBuilder<> IRB(RuntimeID->getNextNode());
    Value *RuntimeValue = tryConvertToIntTy(IRB, Arg, DFS.Int64Type);
    if (!RuntimeValue) {
      continue;
    }

    // Get Shadow
    if (Instruction *Shadow = dyn_cast<Instruction>(getShadow(Arg))) {
      // If RuntimeValue is an instruction, it will be immediately after
      // runtime ID (since we just inserted it above), and this will work
      if (isa<Instruction>(RuntimeValue)) {
        IRB.SetInsertPoint(getFirstCommonInsertionPoint(
          &Arg->getParent()->getEntryBlock(), Shadow, RuntimeValue));
      } else {
        // If RuntimeValue is not an instruction, we want to insert after
        // Shadow and RuntimeValue
        IRB.SetInsertPoint(getFirstCommonInsertionPoint(
          &Arg->getParent()->getEntryBlock(), Shadow, RuntimeID));
      }

      CallInst *CI = IRB.CreateCall(DFS.DFSanLogArgumentFn,
                                     {ID, RuntimeID, RuntimeValue, Shadow});
      CI->setTailCallKind(CallInst::TailCallKind::TCK_Tail);
    }
  }
}

// Take a value, try to convert it to the passed in intType. Fails
// if the value isn't an int or pointer
Value *DFSanFunction::tryConvertToIntTy(IRBuilder<> &IRB, Value *V,
                                        Type *IntTy) {
  assert(IntTy->isIntegerTy() && "Calling tryConvertToIntTy with non-int type");
  if (isa<IntegerType>(V->getType())) {
    // XXX: For now hardcoding to always unsigned, issue #36
    return IRB.CreateIntCast(V, IntTy, false);
  }

  if (isa<PointerType>(V->getType())) {
    return IRB.CreatePtrToInt(V, IntTy);
  }

  if (V->getType()->isFloatingPointTy()) {
    // Bitcast the FP value to an integer of the same width, then widen to
    // IntTy. This preserves the raw IEEE bit pattern so the parser sees the
    // runtime value as a bit vector.
    unsigned FPBits = V->getType()->getPrimitiveSizeInBits();
    Type *SameWidthIntTy = IntegerType::get(V->getContext(), FPBits);
    Value *AsInt = IRB.CreateBitCast(V, SameWidthIntTy);
    return IRB.CreateIntCast(AsInt, IntTy, false);
  }

  DEBUG_WITH_TYPE("DFSAN_FIXME",
                  errs() << "TryToConvertToIntTy on non-int, non-ptr, "
                            "non-floating-point");
  return nullptr;
}

Instruction *DFSanFunction::getNextInsertionPoint(Instruction *I) {
  if (InvokeInst *II = dyn_cast<InvokeInst>(I)) {
    // If this is the only instruction that leads to the normal destination,
    // we can just log at the normal destination
    if (II->getNormalDest()->getSinglePredecessor()) {
      return &*II->getNormalDest()->getFirstInsertionPt();
    } else {
      errs() << "Found invoke instruction with shared normal destination\n";
      errs() << *II << "\n";
      exit(EXIT_FAILURE);
    }
  }

  assert(!I->isTerminator() &&
         "GetNextInsertionPoint on an unhandled terminator");
  if (isa<PHINode>(I) || isa<LandingPadInst>(I)) {
    return &*I->getParent()->getFirstInsertionPt();
  } else {
    return I->getNextNode();
  }
}

// Get the first instruction guaranteed to be dominated by both V1 and V2.
// If one of them is a non-instruction, it dominates everything (assuming
// they come from the same function...), so we can just return the first
// insertion point after the other.
//
// If they are both instructions we hope one dominates the other. If that's
// not the case, we iterate down their descendant basic blocks until we find
// one in common.
//
// Used when we need to insert an instruction that relies on two different
// values which we don't know the dominator ordering of
// XXX: This doesn't actually chain well
Instruction *DFSanFunction::getFirstCommonInsertionPoint(BasicBlock *Start,
                                                         Value *V1,
                                                         Value *V2) {
  Instruction *I1 = dyn_cast<Instruction>(V1);
  Instruction *I2 = dyn_cast<Instruction>(V2);
  if (!I1 && !I2)
    return &*Start->getFirstInsertionPt();

  Instruction *FCD = nullptr;
  if (!I1) {
    FCD = I2;
  } else if (!I2) {
    FCD = I1;
  } else if (I1 == I2 || AI->DT.dominates(I1, I2)) {
    FCD = I2;
  } else if (AI->DT.dominates(I2, I1)) {
    FCD = I1;
  }

  if (FCD && !FCD->isTerminator()) {
    if (isa<PHINode>(FCD)) {
      return &*FCD->getParent()->getFirstInsertionPt();
    } else {
      return FCD->getNextNode();
    }
  }

  // Since neither dominates the other, they are
  // not in the same basic block
  SmallVector<BasicBlock*, 8> I1Descendants;
  assert(I1 && I2 &&
         "One is not an instruction. This should be handled somehow\n");
  AI->DT.getDescendants(I1->getParent(), I1Descendants);

  SmallVector<BasicBlock*, 8> I2Descendants;
  AI->DT.getDescendants(I2->getParent(), I2Descendants);

  SmallPtrSet<BasicBlock*, 8> I2DescendantsSet;
  for (BasicBlock *BB: I2Descendants) {
    I2DescendantsSet.insert(BB);
  }

  for (BasicBlock *BB: I1Descendants) {
    if (I2DescendantsSet.count(BB))
      return &*BB->getFirstInsertionPt();
  }

  errs() << "Failed to find first common dominatee for " << *V1 << " and "
         << *V2 << "\n";
  exit(EXIT_FAILURE);
}

// If the value is an argument, mark it for later logging. If it's an
// instruction, make sure it has an ID so can later be referred to in the
// log/when the parser server is queried
void DFSanFunction::markForLogging(Value *V) {
  if (Argument *Arg = dyn_cast<Argument>(V)) {
    ArgsToLog.insert(Arg);
  }

  if (Instruction *I = dyn_cast<Instruction>(V)) {
    if (!DFS.LoggedInstructions.count(I)) {
      assignIDTo(I);
    }
  }
}

// Get the values that this scev relies on
ScevDepsSet DFSanFunction::getDepsFor(const SCEV *S) {
  class DepFinderVisitor {
  public:
    ScevDepsSet Out;
    bool follow(const SCEV *S) {
      if (const SCEVUnknown *U = dyn_cast<SCEVUnknown>(S)) {
        Value *V = U->getValue();
        if (isa<Instruction>(V) ||
            isa<Argument>(V)) {
          LLVM_DEBUG(errs() << "\tAdding dep " << *V << "\n");
          Out.insert(V);
        }
      }
      return true;
    }
    bool isDone() { return false; }
  };

  DepFinderVisitor Visitor;
  visitAll(S, Visitor);
  return Visitor.Out;
}

// Does this scev have an addRec? If not, we don't care
bool DFSanFunction::containsAddRec(const SCEV *S) {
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

void DFSanFunction::markDepsForLogging(const SmallPtrSetImpl<Value *> &Deps) {
  for (Value *Dep : Deps) {
    // If we can't log the dep, skip it
    if (!isLoggingSupported(Dep)) {
      continue;
    }

    if (Argument *Arg = dyn_cast<Argument>(Dep)) {
      ArgsToLog.insert(Arg);
    }

    if (!isa<Constant>(Dep)) {
      DepsToLog.insert(Dep);
    }
  }
}

// If the passed Value is Scevable, log its dependencies
// XXX: Instead of logging deps, we could write our own scalarEvolution or
// modify the existing scalar evolution to take a list of 'valid endpoints'
// (everything we have deps/ops for), and have it stop on those if it can't
// find anything below instead of continuing and getting unknowns for things
// we don't have logged. However, I think that would be Hard, so I'm passing
// on that for now.
void DFSanFunction::markScevDepsForLogging(Value *V) {
  if (!AI->SE.isSCEVable(V->getType())) {
    return;
  }
  const SCEV *Scev = AI->SE.getSCEV(V);
  if (!containsAddRec(Scev)) {
    return;
  }

  markDepsForLogging(getDepsFor(Scev));
}


void DFSanFunction::markLoopDepsForLogging(Loop *L) {
  class DepsMarker : public InstVisitor<DepsMarker> {
  private:
    DFSanFunction &DFSF;
    const Loop *L;
    // A loop is valid if loop_handler_sym will be able to
    // analyze it
    bool ValidLoop;
    ScevDepsSet Deps;

  public:
    DepsMarker(DFSanFunction &DFSF, const Loop *L) : DFSF(DFSF), L(L) {}

    void run() {
      LLVM_DEBUG(errs() << "Getting deps for loop ";
                 L->getHeader()->printAsOperand(errs()); errs() << "\n");
      assert(Deps.size() == 0 && "Should not be calling run more than once");
      ValidLoop = true;
      SmallVector<BasicBlock *, 2> ExitingBBs;
      L->getExitingBlocks(ExitingBBs);
      for (BasicBlock *Exit : ExitingBBs) {
        Instruction *TI = Exit->getTerminator();
        if (BranchInst *B = dyn_cast<BranchInst>(TI)) {
          // loop_handler_sym doesn't handle nonconditional branches, so neither
          // do we
          if (!B->isConditional()) {
            LLVM_DEBUG(errs()
                       << "\tLoop is invalid -- Found nonconditional branch: "
                       << *B << "\n");
            return;
          }
          // If the condition is not an instruction, it's live for the whole
          // function, so it doesn't add any dependencies
          if (Instruction *I = dyn_cast<Instruction>(B->getCondition())) {
            visit(I);
          }
        }
      }

      if (ValidLoop) {
        DFSF.markDepsForLogging(Deps);
      }
    }

    void visitValue(Value *V) {
      if (Instruction *I = dyn_cast<Instruction>(V)) {
        visit(*I);
      }
    }

    // For each cmp which the loop exits rely on, we do the same thing
    // we do in loop_handler_sym, except instead of actually calculating
    // anything, we just log the deps of the scevs we use for calculations
    // in loop_handler_sym.
    // XXX: have shared code between this and loop_handler_sym.cpp?
    void visitCmpInst(CmpInst &CI) {
      LLVM_DEBUG(errs() << "\tVisiting cmp " << CI << "\n");
      using namespace PatternMatch;
      Value *V1, *V2, *Invariant, *InductionVar;
      CmpInst::Predicate Pred;
      if (!match(&CI, m_ICmp(Pred, m_Value(V1), m_Value(V2)))) {
        ValidLoop = false;
        LLVM_DEBUG(errs() << "\tFailed to match for cmp\n");
        return;
      }

      if (L->isLoopInvariant(V2) &&
          DFSF.AI->SE.isSCEVable(V1->getType())) {
        Invariant = V2;
        InductionVar = V1;
      } else if (L->isLoopInvariant(V1) &&
                 DFSF.AI->SE.isSCEVable(V2->getType())) {
        Invariant = V1;
        InductionVar = V2;
      } else {
        // XXX: For now, only support one side fully invariant, one side scev
        LLVM_DEBUG(errs() << "\tFailed to get Invariant/Induction split\n");
        ValidLoop = false;
        return;
      }

      auto NewDeps = getDepsFor(DFSF.AI->SE.getSCEV(InductionVar));
      Deps.insert(NewDeps.begin(), NewDeps.end());
      Deps.insert(Invariant);
    }

    void visitBinaryOperator(BinaryOperator &BO) {
      LLVM_DEBUG(errs() << "Visiting Binary " << BO << "\n");
      if (BO.getOpcode() == Instruction::BinaryOps::And ||
          BO.getOpcode() == Instruction::BinaryOps::Or) {
        visitValue(BO.getOperand(0));
        visitValue(BO.getOperand(1));
      }
    }
  };

  DepsMarker DM(*this, L);
  DM.run();
}

void DFSanFunction::logMarkedDeps() {
  IRBuilder<> IRB(&*F->getEntryBlock().getFirstInsertionPt());

  for (Value *Dep : DepsToLog) {
    Value *ID = getOperandID(Dep);
    if (Instruction *I = dyn_cast<Instruction>(Dep)) {
      IRB.SetInsertPoint(getNextInsertionPoint(I));
    } else {
      IRB.SetInsertPoint(&*F->getEntryBlock().getFirstInsertionPt());
    }

    Value *RuntimeValue = tryConvertToIntTy(IRB, Dep, DFS.Int64Type);
    if (!RuntimeValue) {
      LLVM_DEBUG(errs() << "\tFailed to convert dep " << *Dep << " to int\n");
      continue;
    }

    // If an instruction is tainted, it must either be logged or calculable.
    // Thus, we don't need a dep for it. Thus, we pass in its shadow -- we
    // only log the dep if the shadow is 0
    Value *Shadow = getShadow(Dep);
    Instruction *IP = getFirstCommonInsertionPoint(&F->getEntryBlock(),
                                                   RuntimeValue, Shadow);
    IRB.SetInsertPoint(IP);
    CallInst *CI =
        IRB.CreateCall(DFS.DFSanLogDepFn, {ID, RuntimeValue, Shadow});
    CI->setTailCallKind(CallInst::TailCallKind::TCK_Tail);
  }
}

// For an edge From -> PhiBB whose incoming value is a constant, find the
// conditional branch that chose the edge: From's own terminator, or the
// nearest one above From along a single-predecessor chain (the shape clang
// emits for && / || / ?: at -O0).  Dir is the branch value that leads here.
static bool findControllingBranch(BasicBlock *From, BasicBlock *PhiBB,
                                  BranchInst *&BI, bool &Dir) {
  BasicBlock *Cur = From;
  BasicBlock *Below = PhiBB;
  for (int Depth = 0; Depth < 8; ++Depth) {
    BranchInst *B = dyn_cast<BranchInst>(Cur->getTerminator());
    if (!B)
      return false;
    if (B->isConditional()) {
      if (B->getSuccessor(0) == Below) { Dir = true; BI = B; return true; }
      if (B->getSuccessor(1) == Below) { Dir = false; BI = B; return true; }
      return false;
    }
    BasicBlock *Pred = Cur->getSinglePredecessor();
    if (!Pred)
      return false;
    Below = Cur;
    Cur = Pred;
  }
  return false;
}

// -dfsan-store-implicit.  Walk up from the store's block along single
// predecessors collecting the conditional branches and switches that lead
// here, nearest first.  The store block's own terminator does not control the
// store, so the walk starts at its predecessor.  Every conditional terminator
// on the chain must have the block below it as a successor; otherwise the
// chain is not a straight path and the walk stops.  For a switch the bool is
// true when a case label leads to the block below, false for the default.
static Value *selectingCondition(Instruction *Term) {
  if (BranchInst *B = dyn_cast<BranchInst>(Term))
    return B->getCondition();
  return cast<SwitchInst>(Term)->getCondition();
}

//
// One merge shape is allowed: a block reached only through forwarding blocks
// (unconditional branch) that all root at successors of the same switch.
// -fprofile-instr-generate gives each case label of a shared body its own
// counter block and chains them, so `case ' ': case '\n': done = 1;` looks
// like that.  The parser (dfsan_parse_scev.cpp, implicitStoreBelowSet)
// mirrors this walk to recover which switch successors lead to the store.
static BasicBlock *forwardingMergeRoot(BasicBlock *Cur,
                                       SmallVectorImpl<BasicBlock *> &Below) {
  BasicBlock *Ctrl = nullptr;
  SmallVector<BasicBlock *, 16> Work(pred_begin(Cur), pred_end(Cur));
  SmallPtrSet<BasicBlock *, 32> Seen;
  while (!Work.empty()) {
    BasicBlock *P = Work.pop_back_val();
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
    Work.append(pred_begin(P), pred_end(P));
  }
  return Ctrl;
}

static void collectControllingBranches(
    BasicBlock *StoreBB,
    SmallVectorImpl<std::pair<Instruction *, bool>> &Out) {
  BasicBlock *Cur = StoreBB;
  for (int Depth = 0; Depth < 8; ++Depth) {
    SmallVector<BasicBlock *, 8> BelowSet;
    BasicBlock *Ctrl = nullptr;
    if (BasicBlock *P = Cur->getSinglePredecessor()) {
      BelowSet.push_back(Cur);
      Ctrl = P;
    } else {
      Ctrl = forwardingMergeRoot(Cur, BelowSet);
      if (!Ctrl)
        return;
    }
    auto InBelow = [&](BasicBlock *B) { return is_contained(BelowSet, B); };
    Instruction *T = Ctrl->getTerminator();
    if (BranchInst *B = dyn_cast<BranchInst>(T)) {
      if (B->isConditional()) {
        if (InBelow(B->getSuccessor(0)))
          Out.emplace_back(B, true);
        else if (InBelow(B->getSuccessor(1)))
          Out.emplace_back(B, false);
        else
          return;
      }
    } else if (SwitchInst *SW = dyn_cast<SwitchInst>(T)) {
      bool IsCase = false;
      for (auto &Case : SW->cases())
        if (InBelow(Case.getCaseSuccessor()))
          IsCase = true;
      if (!IsCase && !InBelow(SW->getDefaultDest()))
        return;
      Out.emplace_back(SW, IsCase);
    } else {
      return;
    }
    Cur = Ctrl;
  }
}

// A stored value that is a copy: a ConstantInt, or (with
// -dfsan-store-implicit-copies) a load or a function argument, possibly
// through an integer cast.  Copies carry whatever label their source has and
// never compound one through arithmetic.
static bool isWriteConstantValue(Value *V) {
  if (isa<ConstantInt>(V))
    return true;
  if (!ClStoreImplicitCopies)
    return false;
  while (auto *C = dyn_cast<CastInst>(V)) {
    if (!C->isIntegerCast())
      return false;
    V = C->getOperand(0);
  }
  return isa<LoadInst>(V) || isa<Argument>(V);
}

// Write-constant location: every store to it is a ConstantInt (or a copy,
// see isWriteConstantValue), so a label carried into it cannot compound
// through arithmetic on the location.
//  - alloca: all users are loads, stores of ConstantInt, or lifetime
//    markers (no address escape);
//  - GEP with constant indices into a struct: every store in the module
//    through a GEP with the same source struct type and index list is a
//    ConstantInt (verdict cached per struct/field in the module pass).
bool DFSanFunction::isWriteConstantLocation(Value *Ptr) {
  if (AllocaInst *AI = dyn_cast<AllocaInst>(Ptr)) {
    if (!AI->getAllocatedType()->isIntegerTy())
      return false;
    for (User *U : AI->users()) {
      if (isa<LoadInst>(U))
        continue;
      if (StoreInst *SI = dyn_cast<StoreInst>(U)) {
        if (SI->getPointerOperand() != AI ||
            !isWriteConstantValue(SI->getValueOperand()))
          return false;
        continue;
      }
      if (IntrinsicInst *II = dyn_cast<IntrinsicInst>(U))
        if (II->isLifetimeStartOrEnd())
          continue;
      return false;
    }
    return true;
  }

  GetElementPtrInst *GEP = dyn_cast<GetElementPtrInst>(Ptr);
  if (!GEP || !isa<StructType>(GEP->getSourceElementType()) ||
      !GEP->hasAllConstantIndices())
    return false;
  std::vector<uint64_t> Idxs;
  for (Value *Ix : GEP->indices())
    Idxs.push_back(cast<ConstantInt>(Ix)->getZExtValue());
  auto Key = std::make_pair(GEP->getSourceElementType(), Idxs);
  auto Cached = DFS.WriteConstFieldCache.find(Key);
  if (Cached != DFS.WriteConstFieldCache.end())
    return Cached->second;

  bool Verdict = true;
  for (Function &Fn : *F->getParent()) {
    for (BasicBlock &BB : Fn) {
      for (Instruction &I : BB) {
        StoreInst *SI = dyn_cast<StoreInst>(&I);
        if (!SI)
          continue;
        GetElementPtrInst *G =
            dyn_cast<GetElementPtrInst>(SI->getPointerOperand());
        if (!G || G->getSourceElementType() != Key.first ||
            !G->hasAllConstantIndices() || G->getNumIndices() != Idxs.size())
          continue;
        bool Same = true;
        unsigned K = 0;
        for (Value *Ix : G->indices())
          if (cast<ConstantInt>(Ix)->getZExtValue() != Idxs[K++]) {
            Same = false;
            break;
          }
        if (Same && !isWriteConstantValue(SI->getValueOperand()))
          Verdict = false;
        if (!Verdict)
          break;
      }
      if (!Verdict)
        break;
    }
    if (!Verdict)
      break;
  }
  DFS.WriteConstFieldCache[Key] = Verdict;
  return Verdict;
}

// Returns the shadow a constant store should carry under
// -dfsan-store-implicit, or nullptr when the scope rule does not hold.  The
// selecting branches and the shadow are recorded in ImplicitStores for the
// logger.  Only branches whose condition has a statically non-zero shadow
// are kept (at most 4); the others can never contribute a label.
Value *DFSanFunction::implicitStoreShadow(StoreInst &SI) {
  Value *Val = SI.getValueOperand();
  if (!isa<ConstantInt>(Val))
    return nullptr;
  uint64_t Size = SI.getDataLayout().getTypeStoreSize(Val->getType());
  if (Size != 1 && Size != 2 && Size != 4 && Size != 8)
    return nullptr;
  if (!isWriteConstantLocation(SI.getPointerOperand()))
    return nullptr;

  SmallVector<std::pair<Instruction *, bool>, 4> Chain;
  collectControllingBranches(SI.getParent(), Chain);
  if (Chain.empty())
    return nullptr;

  ImplicitStoreInfo Info;
  for (auto &P : Chain) {
    Value *Cond = selectingCondition(P.first);
    Value *CondShadow = getShadow(Cond);
    if (CondShadow == DFS.getZeroShadow(Cond))
      continue;
    if (Info.Branches.size() == 4)
      break;
    Info.Branches.push_back(P);
    Info.Shadow = Info.Shadow
                      ? combineShadows(Info.Shadow, CondShadow, SI.getIterator())
                      : CondShadow;
  }
  if (!Info.Shadow)
    return nullptr;

  LLVM_DEBUG(errs() << "Store-implicit: " << SI << " under "
                    << Info.Branches.size() << " branch(es)\n");
  ImplicitStores[&SI] = Info;
  return Info.Shadow;
}

// -dfsan-arg-implicit.  Every use of Callee must be a direct call passing a
// ConstantInt of 1/2/4/8 bytes for ArgNo, with at least two distinct values
// across the module; otherwise the label could not select between anything
// (one value) or the callee has hidden callers (address escape).  Verdict is
// cached per (function, parameter) in the module pass.
const DataFlowSanitizer::ConstArgVerdict &
DFSanFunction::constArgVerdict(Function *Callee, unsigned ArgNo) {
  auto Key = std::make_pair(Callee, ArgNo);
  auto Cached = DFS.ConstArgCache.find(Key);
  if (Cached != DFS.ConstArgCache.end())
    return Cached->second;

  DataFlowSanitizer::ConstArgVerdict V;
  V.Ok = false;
  do {
    if (Callee->isDeclaration() || Callee->isVarArg() ||
        !DFS.isInstrumented(Callee) || ArgNo >= Callee->arg_size())
      break;
    Type *PT = Callee->getFunctionType()->getParamType(ArgNo);
    if (!PT->isIntegerTy())
      break;
    uint64_t Size = Callee->getDataLayout().getTypeStoreSize(PT);
    if (Size != 1 && Size != 2 && Size != 4 && Size != 8)
      break;
    bool AllConst = true;
    for (const Use &U : Callee->uses()) {
      const CallBase *CB = dyn_cast<CallBase>(U.getUser());
      if (!CB || !CB->isCallee(&U) || CB->arg_size() <= ArgNo) {
        AllConst = false;
        break;
      }
      const ConstantInt *CI = dyn_cast<ConstantInt>(CB->getArgOperand(ArgNo));
      if (!CI) {
        AllConst = false;
        break;
      }
      uint64_t Val = CI->getValue().getZExtValue();
      if (!is_contained(V.Values, Val))
        V.Values.push_back(Val);
    }
    V.Ok = AllConst && V.Values.size() >= 2;
  } while (false);
  return DFS.ConstArgCache[Key] = V;
}

// Returns the shadow a constant call argument should carry under
// -dfsan-arg-implicit, or nullptr when the scope rule does not hold.  The
// selecting branches, the shadow and the other constants are recorded in
// ImplicitArgs for the logger.  Same chain walk and branch filter as
// implicitStoreShadow.
Value *DFSanFunction::implicitArgShadow(CallBase &CB, unsigned ArgNo) {
  Function *Callee = CB.getCalledFunction();
  if (!Callee || ArgNo >= CB.arg_size())
    return nullptr;
  ConstantInt *CI = dyn_cast<ConstantInt>(CB.getArgOperand(ArgNo));
  if (!CI)
    return nullptr;
  const DataFlowSanitizer::ConstArgVerdict &V = constArgVerdict(Callee, ArgNo);
  if (!V.Ok)
    return nullptr;

  SmallVector<std::pair<Instruction *, bool>, 4> Chain;
  collectControllingBranches(CB.getParent(), Chain);
  if (Chain.empty())
    return nullptr;

  ImplicitArgInfo Info;
  Info.ArgNo = ArgNo;
  uint64_t Val = CI->getValue().getZExtValue();
  for (uint64_t O : V.Values)
    if (O != Val) {
      Info.Other = O;
      ++Info.NOther;
    }
  for (auto &P : Chain) {
    Value *Cond = selectingCondition(P.first);
    Value *CondShadow = getShadow(Cond);
    if (CondShadow == DFS.getZeroShadow(Cond))
      continue;
    if (Info.Branches.size() == 4)
      break;
    Info.Branches.push_back(P);
    Info.Shadow = Info.Shadow
                      ? combineShadows(Info.Shadow, CondShadow, CB.getIterator())
                      : CondShadow;
  }
  if (!Info.Shadow)
    return nullptr;

  LLVM_DEBUG(errs() << "Arg-implicit: " << CB << " arg " << ArgNo << " under "
                    << Info.Branches.size() << " branch(es)\n");
  ImplicitArgs[&CB].push_back(Info);
  return Info.Shadow;
}

void DFSanFunction::fixUpPHINode(PHIFixupElement &P) {
  LLVM_DEBUG(errs() << "PHI-FixUp: " << *P.Phi << "\n");
  unsigned N = P.Phi->getNumIncomingValues();

  // Implicit-flow edges: constant incoming values chosen by a branch.
  std::vector<BranchInst *> EdgeBr(N, nullptr);
  std::vector<bool> EdgeDir(N, false);
  bool AnyImplicit = false;
  if (ClPhiImplicit && P.Phi->getType()->isIntegerTy()) {
    for (unsigned Val = 0; Val != N; ++Val) {
      if (!isa<ConstantInt>(P.Phi->getIncomingValue(Val)))
        continue;
      BranchInst *BI = nullptr; bool Dir = false;
      if (findControllingBranch(P.Phi->getIncomingBlock(Val),
                                P.Phi->getParent(), BI, Dir)) {
        EdgeBr[Val] = BI; EdgeDir[Val] = Dir; AnyImplicit = true;
      }
    }
  }
  PHINode *BrIdPhi = nullptr;
  PHINode *CondValPhi = nullptr;
  if (AnyImplicit) {
    BrIdPhi = PHINode::Create(DFS.Int64Type, N, "implBrPN", P.LoggerPhi);
    CondValPhi = PHINode::Create(DFS.BoolType, N, "implCondPN", P.LoggerPhi);
  }

  for (unsigned Val = 0; Val != N; ++Val) {
    Value *IncVal = P.Phi->getIncomingValue(Val);
    BasicBlock *IncBB = P.Phi->getIncomingBlock(Val);
    Value *ShadowIn = getShadow(IncVal);
    if (EdgeBr[Val])
      ShadowIn = getShadow(EdgeBr[Val]->getCondition());
    P.ShadowPhi->setIncomingValue(Val, ShadowIn);
    if (P.OriginPhi)
      P.OriginPhi->setIncomingValue(Val, getOrigin(IncVal));

    Value *IncID = getOperandID(IncVal);
    if (IncID == DFS.NoOperandID) {
      DEBUG_WITH_TYPE("DFSAN_FIXME",
          errs() << "\tFIXME: Non-instruction PHI incoming value '" << *IncVal \
                 << "' type '" << *IncVal->getType() << "'\n";
      );
    }
    P.LoggerPhi->setIncomingValue(Val, IncID);
    if (BrIdPhi) {
      Value *BrID = DFS.NoOperandID;
      if (BranchInst *BI = EdgeBr[Val]) {
        // The branch already has an ID when its own log call was inserted;
        // assign one only if it was never logged.
        auto It = DFS.LoggedInstructions.find(BI);
        uint64_t IDVal = It != DFS.LoggedInstructions.end() ? It->second
                                                             : assignIDTo(BI);
        BrID = ConstantInt::get(DFS.Int64Type, IDVal);
      }
      BrIdPhi->addIncoming(BrID, IncBB);
      CondValPhi->addIncoming(ConstantInt::get(DFS.BoolType, EdgeDir[Val]),
                              IncBB);
    }
  }
  // XXX: Maybe if this is 0 we can just not log the PHI?
  // worth revisiting once everything works
  Value *ID = getOperandID(P.Phi);
  LLVM_DEBUG(errs() << "\tID: " << *ID << "\n");

  Instruction *FirstIP = &*P.Phi->getParent()->getFirstInsertionPt();
  IRBuilder<> IRB(FirstIP);

  Value *ShadowToLog = collapseToPrimitiveShadow(P.ShadowPhi, IRB);

  CallInst *CI = IRB.CreateCall(DFS.DFSanLogPHINodeFn,
                                 {ID, P.LoggerPhi, ShadowToLog});
  CI->setTailCallKind(CallInst::TailCallKind::TCK_Tail);

  if (BrIdPhi) {
    Value *Val64 = tryConvertToIntTy(IRB, P.Phi, DFS.Int64Type);
    if (Val64)
      IRB.CreateCall(DFS.DFSanLogPHIImplicitFn,
                     {ID, BrIdPhi, Val64, CondValPhi, ShadowToLog});
  }
}
