//===- DataFlowLogger.inc - DFSan instruction logging ---------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
/// \file
/// This file implements DFSanVisitorLogger, an InstVisitor that generates
/// logging instrumentation for taint propagation in DataFlowSanitizer.
///
/// The logger visits instructions that propagate taint and generates calls to
/// external runtime functions (dfsan_log_*) to record the propagation for
/// symbolic execution and taint tracking.
//
//===----------------------------------------------------------------------===//

//===- DataFlowLogger.inc - DFSan instruction logging implementation ------===//
//
// This file contains the implementation of DFSanVisitorLogger methods.
// It is meant to be included in DataFlowSanitizer.cpp after the
// DFSanFunction class definition.
//
//===----------------------------------------------------------------------===//

// Note: This file is included inside DataFlowSanitizer.cpp which already has
// "using namespace llvm;" and DEBUG_TYPE defined, so we don't repeat them here.
// Helper functions typeHasArrays and isAMustTailRetVal are also already
// defined in DataFlowSanitizer.cpp.

inline bool DFSanVisitorLogger::shouldProcess(Instruction *I) {
  // Only process original instructions, not DFSAN-added ones
  return (DFSF.OriginalInstructions.count(I) == 1);
}

inline void DFSanVisitorLogger::addCall(IRBuilder<> &IRB, FunctionCallee &Fn,
                                        ArrayRef<Value *> Args) {
  CallInst *CI = IRB.CreateCall(Fn, Args);
  CI->setTailCallKind(CallInst::TailCallKind::TCK_Tail);
}

bool DFSanVisitorLogger::propagatesTaint(Instruction *I) {
  if (!DFSF.ValShadowMap.count(I))
    return false;

  if (DFSF.ValShadowMap[I] == DFSF.DFS.getZeroShadow(I))
    return false;

  return true;
}

// Generates code to log a Load instruction.
//
// If the Load instruction is not tainted or has a taint label of 0 (at compile
// time) then the instruction is not logged.
//
// Otherwise, "dfsan_log_load" will be called *after* the load happens.  The
// concrete loaded value is passed (zero-extended to i64) so the parser can
// handle partially-tainted loads where only some bytes carry taint.
void DFSanVisitorLogger::visitLoadInst(LoadInst &LI) {
  if (!shouldProcess(&LI))
    return;

  LLVM_DEBUG(errs() << "Load: " << LI << "\n");

  Value *Pointer = LI.getPointerOperand();
  Value *Shadow = DFSF.getShadow(&LI);
  Value *AddrShadow = DFSF.getShadow(Pointer);

  if (Shadow == DFSF.DFS.getZeroShadow(&LI) &&
      AddrShadow == DFSF.DFS.getZeroShadow(Pointer))
    return;

  IRBuilder<> IRB(&LI);
  Instruction *ShadowInst = dyn_cast<Instruction>(Shadow);

  if (ShadowInst) {
    IRB.SetInsertPoint(ShadowInst->getNextNode());
  }

  Value *ShadowToLog =
    DFSF.collapseToPrimitiveShadow(Shadow, IRB.GetInsertPoint());

  // We use the shadow value for the return instruction in the log call, so we
  // need to add our code *after* the shadow has been read in. This way, all of
  // the shadow's dependencies are properly dominated. We do
  // getFirstCommonInsertionPoint because shadow computations are not always
  // before the load.
  IRB.SetInsertPoint(DFSF.getFirstCommonInsertionPoint(LI.getParent(), &LI,
                                                       ShadowToLog));

  Value *Addr = IRB.CreatePointerCast(Pointer, DFSF.DFS.IntptrTy);
  Value *ID = DFSF.getIDFor(&LI);

  Value *LoadedVal = DFSF.tryConvertToIntTy(IRB, &LI, DFSF.DFS.Int64Type);
  if (!LoadedVal)
    LoadedVal = ConstantInt::get(DFSF.DFS.Int64Type, 0);

  addCall(IRB, DFSF.DFS.DFSanLogLoadFn, { ID, Addr, LoadedVal, ShadowToLog, AddrShadow });
  DFSF.markForLogging(Pointer);
  DFSF.markScevDepsForLogging(Pointer);
}

// Generate code to log a Store Instruction
//
// Store instructions are different from all others in that they always
// propagate taint, but they may not do so in the instruction itself. Sometimes
// DFS will track the label using a separate local variable. So what we do
// instead is check if the value to be stored is propagating taint, and if it
// does then we call dfsan_log_store_instr with details about the value and the
// destination address.
void DFSanVisitorLogger::visitStoreInst(StoreInst &SI) {
  if (!shouldProcess(&SI))
    return;

  LLVM_DEBUG(errs() << "Store: " << SI << "\n");

  // Stores always propagate taint, but we have to check if the operand has
  // taint at all. Note that if op is an Argument, this will insert code to load
  // the shadow at runtime, and then the logging callback will check if there's
  // taint transfer or not.
  Value *Op = SI.getValueOperand();
  Value *Pointer = SI.getPointerOperand();

  Value *Shadow = DFSF.getShadow(Op);
  Value *AddrShadow = DFSF.getShadow(Pointer);

  // -dfsan-store-implicit: the stored constant carries the selecting
  // branches' labels (see DFSanFunction::implicitStoreShadow).
  auto ImplIt = DFSF.ImplicitStores.find(&SI);
  const DFSanFunction::ImplicitStoreInfo *Impl =
      ImplIt != DFSF.ImplicitStores.end() ? &ImplIt->second : nullptr;
  if (Impl)
    Shadow = Impl->Shadow;

  if (Shadow == DFSF.DFS.getZeroShadow(Op) &&
      AddrShadow == DFSF.DFS.getZeroShadow(Pointer))
    return;

  IRBuilder<> IRB(DFSF.getNextInsertionPoint(&SI));

  Value *Addr = IRB.CreatePointerCast(Pointer, DFSF.DFS.IntptrTy);
  Value *ID = DFSF.getIDFor(&SI);

  Value *ShadowToLog =
    DFSF.collapseToPrimitiveShadow(Shadow, IRB.GetInsertPoint());

  if (Impl) {
    // Logged *before* the store so the runtime can read the old value.  The
    // regular STORE message still follows and performs the memory write in
    // the parser.
    IRBuilder<> PreIRB(&SI);
    Value *PreAddr = PreIRB.CreatePointerCast(Pointer, DFSF.DFS.IntptrTy);
    Value *Val64 = DFSF.tryConvertToIntTy(PreIRB, Op, DFSF.DFS.Int64Type);
    uint64_t Size = SI.getDataLayout().getTypeStoreSize(Op->getType());
    Value *BrIDs[4];
    uint64_t DirMask = 0;
    for (unsigned K = 0; K < 4; ++K) {
      uint64_t IDVal = 0;
      if (K < Impl->Branches.size()) {
        Instruction *BI = Impl->Branches[K].first;
        // The branch/switch already has an ID when its own log call was
        // inserted; assign one only if it was never logged.
        auto It = DFSF.DFS.LoggedInstructions.find(BI);
        IDVal = It != DFSF.DFS.LoggedInstructions.end() ? It->second
                                                         : DFSF.assignIDTo(BI);
        if (Impl->Branches[K].second)
          DirMask |= (uint64_t)1 << K;
        DFSF.markForLogging(selectingCondition(BI));
      }
      BrIDs[K] = ConstantInt::get(DFSF.DFS.Int64Type, IDVal);
    }
    Value *PreShadow =
        DFSF.collapseToPrimitiveShadow(Shadow, PreIRB.GetInsertPoint());
    addCall(PreIRB, DFSF.DFS.DFSanLogStoreImplicitFn,
            {ID, PreAddr, Val64, ConstantInt::get(DFSF.DFS.Int64Type, Size),
             BrIDs[0], BrIDs[1], BrIDs[2], BrIDs[3],
             ConstantInt::get(DFSF.DFS.Int64Type, DirMask), PreShadow});
  }

  addCall(IRB, DFSF.DFS.DFSanLogStoreFn, { ID, Addr, ShadowToLog, AddrShadow });
  DFSF.markForLogging(Op);
  DFSF.markForLogging(Pointer);
  DFSF.markScevDepsForLogging(Pointer);
  DFSF.markScevDepsForLogging(Op);
}

void DFSanVisitorLogger::visitCastInst(CastInst &CI) {
  if (!shouldProcess(&CI) || !propagatesTaint(&CI)) {
    return;
  }

  if (!(CI.getDestTy()->isIntegerTy() || CI.getDestTy()->isPointerTy() ||
        CI.getDestTy()->isFloatingPointTy())) {
    return;
  }

  DFSF.markForLogging(CI.getOperand(0));
}

// A binaryAnything is either a BinaryOperator or a CmpInst, both of which take
// two arguments and combine their taint
void DFSanVisitorLogger::visitBinaryAnything(Instruction &I) {
  if (!shouldProcess(&I))
    return;

  if (!propagatesTaint(&I))
    return;

  // FP binops are logged like integer ones: operand values travel as their
  // IEEE bit patterns (tryConvertToIntTy) and the parser models them with
  // Z3's FloatingPoint theory under -fp.
  if (!isa<IntegerType>(I.getType()) && !I.getType()->isFloatingPointTy()) {
    // XXX: Support vector binary ops
    DEBUG_WITH_TYPE("DFSAN_FIXME",
        errs() << "\tNot integer binary op, don't know what to do\n"
    );
    return;
  }

  Value *Shadow = DFSF.getShadow(&I);

  IRBuilder<> IRB(DFSF.getNextInsertionPoint(&I));

  Value *ID = DFSF.getIDFor(&I);

  // Any arguments directly touched by a binOp need to be logged (if they're
  // tainted), and all instructions need IDs
  for (unsigned i = 0; i < 2; ++i) {
    DFSF.markForLogging(I.getOperand(i));
  }

  for (unsigned i = 0; i < 2; ++i) {
    if (isa<Constant>(I.getOperand(i))) {
      // We don't need to log var/const
      return;
    }

    assert((isa<Instruction>(I.getOperand(i)) ||
            isa<Argument>(I.getOperand(i))) &&
           "Found non-const, non-inst, non-arg\n");
  }

  // If both operands have the same shadow, either they will both be logged or
  // neither of them will be. Either way, we don't need to log this
  if (DFSF.getShadow(I.getOperand(0)) == DFSF.getShadow(I.getOperand(1)))
    return;

  Value *V0 = DFSF.tryConvertToIntTy(IRB, I.getOperand(0), DFSF.DFS.Int64Type);
  Value *V1 = DFSF.tryConvertToIntTy(IRB, I.getOperand(1), DFSF.DFS.Int64Type);
  if (!(V0 && V1))
    return;

  addCall(IRB, DFSF.DFS.DFSanLogBinaryVarVarFn, { ID, V0, V1, Shadow });
}

// Detect and log the ctype macro pattern emitted by C <ctype.h>.
//
// In C, ctype predicates (isspace, isdigit, etc.) expand to a macro that
// performs a __ctype_b_loc table lookup:
//
//   %call  = call ptr @__ctype_b_loc()
//   %0     = load ptr, ptr %call
//   %idx   = getelementptr i16, ptr %0, i64 (sext c)
//   %1     = load i16, ptr %idx
//   %2     = and i16 %1, <mask>         ← logged here
//
// This function detects the `and` instruction, recovers the character operand,
// and emits a CTYPE message.
//
// In C++, <cctype> functions (std::isspace, etc.) compile to direct function
// calls instead of this macro pattern.  Those are handled by __dfsw_ custom
// wrappers in dfsan_custom.cpp, which emit the same CTYPE message with the
// same mask values.
bool DFSanVisitorLogger::tryLogCtypePattern(BinaryOperator &BO, IRBuilder<> &IRB) {
  // Only interested in AND operations
  if (BO.getOpcode() != Instruction::And)
    return false;

  // Check if one operand is a constant (the mask)
  ConstantInt *MaskConst = dyn_cast<ConstantInt>(BO.getOperand(1));
  if (!MaskConst)
    return false;

  // Ctype masks are 16-bit values, so bail out if the constant needs more
  const APInt &MaskAPInt = MaskConst->getValue();
  if (MaskAPInt.isZero() || MaskAPInt.getActiveBits() > 16)
    return false;
  uint64_t MaskValue = MaskAPInt.getZExtValue();

  // Verify pattern: Load from i16 array indexed by character, possibly
  // widened before the mask (`and i32 (zext i16 %2), 4` at -O0).
  Value *LoadedValue = BO.getOperand(0);
  if (isa<ZExtInst>(LoadedValue) || isa<SExtInst>(LoadedValue))
    LoadedValue = cast<CastInst>(LoadedValue)->getOperand(0);
  LoadInst *LI = dyn_cast<LoadInst>(LoadedValue);
  if (!LI || !LI->getType()->isIntegerTy(16))
    return false;

  // Check if loading from a GEP
  Value *GEPValue = LI->getPointerOperand();
  GetElementPtrInst *GEP = dyn_cast<GetElementPtrInst>(GEPValue);
  if (!GEP || GEP->getNumIndices() != 1)
    return false;

  // Trace back to find the original character value (might be sign-extended)
  Value *CharIndex = GEP->getOperand(1);
  Value *OrigChar = CharIndex;
  if (SExtInst *SExt = dyn_cast<SExtInst>(CharIndex)) {
    OrigChar = SExt->getOperand(0);
  }

  // Verify GEP's base comes from __ctype_b_loc
  Value *Base = GEP->getPointerOperand();
  LoadInst *BaseLoad = dyn_cast<LoadInst>(Base);
  if (!BaseLoad)
    return false;

  CallInst *Call = dyn_cast<CallInst>(BaseLoad->getPointerOperand());
  if (!Call)
    return false;

  Function *F = Call->getCalledFunction();
  if (!F || F->getName() != "__ctype_b_loc")
    return false;

  // Found the ctype pattern!
  LLVM_DEBUG(errs() << "  Detected ctype pattern with mask 0x"
                    << Twine::utohexstr(MaskValue) << "\n");

  // Check if the character has taint
  Value *CharShadow = DFSF.getShadow(OrigChar);
  if (CharShadow == DFSF.DFS.getZeroShadow(OrigChar))
    return true;  // No taint, nothing to log

  // Prepare values for logging
  Value *ID = DFSF.getIDFor(&BO);
  Value *CharValue = DFSF.tryConvertToIntTy(IRB, OrigChar, DFSF.DFS.Int64Type);
  if (!CharValue)
    return false;

  // Mask as a 64-bit value
  Value *MaskVal = ConstantInt::get(DFSF.DFS.Int64Type, MaskValue);

  // Result as a boolean (i1): true if (value & mask) != 0
  Value *Zero = ConstantInt::get(BO.getType(), 0);
  Value *Result = IRB.CreateICmpNE(&BO, Zero);

  // Note: Taint propagation is handled in the main DFSanVisitor::visitBinaryOperator
  // which detects this pattern and sets the shadow before dependent instructions
  // are processed. We just log the constraint here.

  addCall(IRB, DFSF.DFS.DFSanLogCtypeFn, { ID, MaskVal, CharShadow });

  DFSF.markForLogging(OrigChar);
  return true;
}

void DFSanVisitorLogger::visitBinaryOperator(BinaryOperator &BO) {
  if (!shouldProcess(&BO))
    return;

  LLVM_DEBUG(errs() << "Binary Operator: " << BO << "\n");

  IRBuilder<> IRB(DFSF.getNextInsertionPoint(&BO));

  // Try to detect ctype macro pattern first
  if (tryLogCtypePattern(BO, IRB))
    return;  // Successfully logged as ctype, done

  // Otherwise, log as regular binary operation
  visitBinaryAnything(BO);
}

void DFSanVisitorLogger::visitICmpInst(ICmpInst &CI) {
  LLVM_DEBUG(errs() << "ICmp: " << CI << "\n");
  visitBinaryAnything(CI);
}

// Minimal FP support: the parser only understands `fcmp uno` (the isnan
// pattern). For that predicate we mark the operands so any tainted FP
// argument reaches logMarkedArguments and gets a dfsan_log_argument call,
// which is what lets the parser recover a symbolic expression for the
// compare at trace time. Other FP compare predicates are intentionally
// left unlogged.
void DFSanVisitorLogger::visitFCmpInst(FCmpInst &CI) {
  LLVM_DEBUG(errs() << "FCmp: " << CI << "\n");

  if (!shouldProcess(&CI))
    return;

  if (!propagatesTaint(&CI))
    return;

  // Every predicate is logged like an icmp; the parser models the ordered
  // and unordered forms with Z3's FloatingPoint theory under -fp and still
  // handles `fcmp uno` bit-level without it.
  for (unsigned i = 0; i < CI.getNumOperands(); ++i) {
    DFSF.markForLogging(CI.getOperand(i));
  }
  visitBinaryAnything(CI);
}

void DFSanVisitorLogger::visitGetElementPtrInst(GetElementPtrInst &GEP) {
  if (!shouldProcess(&GEP))
    return;

  LLVM_DEBUG(errs() << "GEP: " << GEP << "\n");

  if (GEP.getType()->isVectorTy()) {
    DEBUG_WITH_TYPE("DFSAN_FIXME",
                    errs() << "\tFIXME: Vector GEP, don't know what to do\n");
    return;
  }

  Value *Shadow = DFSF.getShadow(&GEP);
  if (Shadow == DFSF.DFS.getZeroShadow(&GEP))
    return;

  IRBuilder<> IRB(DFSF.getNextInsertionPoint(&GEP));

  // Regardless of whether we are logging the GEP, we need to log any arguments
  // it's using if they're tainted, and we need to make sure that all of its
  // operands have IDs
  for (auto &Op_i : GEP.operands()) {
    DFSF.markForLogging(Op_i.get());
  }

  // If the GEP has multiple non-const operands with different SSA variable
  // shadows, we might need to log it. Otherwise, we're definitely good.
  auto needToLogGep = [&](GetElementPtrInst &GEP) {
    Value *OpShadow = nullptr;
    for (auto &Op : GEP.operands()) {
      if (!isa<Constant>(Op.get())) {
        if (!OpShadow) {
          OpShadow = DFSF.getShadow(Op.get());
        } else if (OpShadow != DFSF.getShadow(Op.get())) {
          return true;
        }
      }
    }

    return false;
  };

  if (!needToLogGep(GEP)) {
    LLVM_DEBUG(errs() << "\tskipping GEP without multiple variable shadows\n");
    return;
  }

  // Create the index information array if needed
  // We reuse the array throughout the function because using allocas for each
  // GEP can result in running out of stack space when you have too many GEPs.
  // For now we assume that most GEPs won't have more than 64 variable indices.
  // Increase this if you get into trouble.
  if (!DFSF.GEPIdxsInfoArray) {
    const unsigned MaxVarIdxs = 64;
    DFSF.GEPIdxsInfoArrayTy = ArrayType::get(DFSF.DFS.Int64Type, MaxVarIdxs);
    Instruction *FirstIP = &*DFSF.F->getEntryBlock().getFirstInsertionPt();
    IRBuilder<> AllocaIRB(FirstIP);
    Value *MaxVarIdxsVal = ConstantInt::get(DFSF.DFS.UInt32Type, MaxVarIdxs);
    DFSF.GEPIdxsInfoArray = AllocaIRB.CreateAlloca(
        DFSF.GEPIdxsInfoArrayTy, MaxVarIdxsVal, "__dfsan_gepIdxsArray");
  }

  Value *Zero = ConstantInt::get(DFSF.DFS.UInt32Type, 0);

  unsigned varIdxsHit = 0;
  Value *PtrToStart = nullptr;
  for (auto &Op_i : GEP.operands()) {
    Value *Op = Op_i.get();
    if (isa<Constant>(Op)) {
      continue;
    }

    Value *N = ConstantInt::get(DFSF.DFS.UInt32Type, varIdxsHit);
    varIdxsHit++;

    Value *OpValue = DFSF.tryConvertToIntTy(IRB, Op, DFSF.DFS.Int64Type);
    assert(OpValue && "Non-int, non-ptr GEP operand?");

    Value *ValuePtr = IRB.CreateGEP(DFSF.GEPIdxsInfoArrayTy,
                                    DFSF.GEPIdxsInfoArray,
                                    { Zero, N });
    IRB.CreateStore(OpValue, ValuePtr);

    if (!PtrToStart) {
      PtrToStart = ValuePtr;
    }
  }

  assert(PtrToStart && "Somehow we didn't log any variables?");

  if (DFSF.GEPIdxsInfoArrayTy->getNumElements() < varIdxsHit) {
    errs() << "FATAL: GEP " << GEP << " has too many variable operands "
           << varIdxsHit << "\n";
    // This should fail in release mode, or there is going to be memory
    // corruption
    std::exit(EXIT_FAILURE);
  }

  Value *ID = DFSF.getIDFor(&GEP);
  Value *VarIdxs = ConstantInt::get(DFSF.DFS.UInt32Type, varIdxsHit);
  addCall(IRB, DFSF.DFS.DFSanLogGEPFn, { ID, PtrToStart, VarIdxs, Shadow });
}

bool DFSanVisitorLogger::shouldSkipCall(const CallBase &CB) {
  if (isa<CallInst>(CB) && cast<CallInst>(CB).isMustTailCall()) {
    DEBUG_WITH_TYPE("DFSAN_FIXME",
      errs() << "\tFIXME: Encountered a musttail call\n");
    return true;
  }

  if (isa<InlineAsm>(CB.getCalledOperand())) {
    DEBUG_WITH_TYPE("DFSAN_FIXME",
      errs() << "\tFIXME: Call to inline assembly\n");
    return true;
  }

  return false;
}

void DFSanVisitorLogger::handleSpecialFunctions(CallBase &CB,
                                                IRBuilder<> &IRB,
                                                StringRef CalleeName) {
  // Hit a throw inside try-catch block
  if (CalleeName == "__cxa_throw") {
    LLVM_DEBUG(errs() << "\tHit @__cxa_throw call, logging fnEnd\n");
    addCall(IRB, DFSF.DFS.DFSanLogFnEndFn, { DFSF.getFunctionID() });
    return;
  }

  // Hit a setjmp or sigsetjmp
  // Note: Longjmps are intercepted via a custom wrapper. We can't do the same
  // for setjmp. If it was called in a wrapper, the stack frame to which
  // longjmp subsequently targets would not exist.
  if (CalleeName == "_setjmp" || CalleeName == "setjmp" ||
      CalleeName == "__sigsetjmp") {
    LLVM_DEBUG(errs() << "\tHit @" << CalleeName << " call, logging setjmp\n");
    Value *JmpBufEnvAddr =
      IRB.CreatePointerCast(CB.getOperand(0), DFSF.DFS.IntptrTy);
    addCall(IRB, DFSF.DFS.DFSanLogSetJmpFn, { JmpBufEnvAddr });
  }
}

bool DFSanVisitorLogger::handleIntrinsic(CallBase &CB, Function *func) {
  if (!func->isIntrinsic())
    return false;

  LLVM_DEBUG(errs() << "\tIntrinsic: " << func->getName() << "\n");

  switch (func->getIntrinsicID()) {
    // Standard C/C++ library intrinsics
    case Intrinsic::abs:
    case Intrinsic::smax:
    case Intrinsic::smin:
    case Intrinsic::umax:
    case Intrinsic::umin:
      visitBinaryAnything(CB);
      break;

    // Bit manipulation intrinsics
    case Intrinsic::bitreverse:
    case Intrinsic::bswap:
    case Intrinsic::ctpop:
    case Intrinsic::ctlz:
    case Intrinsic::cttz:
      if (propagatesTaint(&CB)) {
        DFSF.markForLogging(CB.getOperand(0));
      }
      break;

    // a*b+c contracted by clang.  Three data operands, so the two-value
    // BINARY message does not fit; log each untainted operand's runtime
    // value as a DEP instead (logMarkedDeps skips tainted ones at runtime).
    case Intrinsic::fmuladd:
    case Intrinsic::fma:
      if (propagatesTaint(&CB)) {
        SmallPtrSet<Value *, 3> Deps;
        for (unsigned i = 0; i < 3; ++i) {
          DFSF.markForLogging(CB.getOperand(i));
          Deps.insert(CB.getOperand(i));
        }
        DFSF.markDepsForLogging(Deps);
      }
      break;

    case Intrinsic::fshl:
    case Intrinsic::fshr:
      // All three operands (A, B, shift) can carry taint, so mark them all.
      // If hashing functions using these intrinsics cause performance issues,
      // add them to the DFSan blocklist.
      // XXX: fshr is untested — we tried but couldn't produce llvm.fshr from
      // any C source pattern. Waiting to see one in the wild for a real test.
      if (propagatesTaint(&CB)) {
        DFSF.markForLogging(CB.getOperand(0));
        DFSF.markForLogging(CB.getOperand(1));
        DFSF.markForLogging(CB.getOperand(2));

        // markForLogging only assigns a !dfsan.id so the parser can
        // identify the instruction — it does not emit a runtime log call
        // that captures the concrete value.  The concrete value would
        // normally come from either a LOAD message (dfsan_log_load) or a
        // BINARY_VAR_VAR message (dfsan_log_binary_or_cmp) for a
        // downstream consumer.  But when one data operand is untainted:
        //
        //  1. dfsan_log_load returns early for the untainted operand
        //     (label == 0).
        //  2. fshl/fshr are intrinsic calls, not BinaryOperators, so
        //     visitBinaryAnything never fires for them.
        //  3. The combined shadow equals the tainted operand's shadow,
        //     so every downstream BinaryOperator that consumes this
        //     result has two operands with the *same* shadow and gets
        //     skipped by the same-shadow optimisation in
        //     visitBinaryAnything.
        //
        // The untainted operand therefore has no concrete value anywhere
        // the parser can find it, which crashes the expression builder.
        // Emit a BINARY_VAR_VAR for the two data operands (A, B) when
        // their shadows differ so the parser can fall back to concrete
        // values.  The shift amount (operand 2) is always an IR constant.
        Value *S0 = DFSF.getShadow(CB.getOperand(0));
        Value *S1 = DFSF.getShadow(CB.getOperand(1));
        if (S0 != S1) {
          IRBuilder<> IRB(DFSF.getNextInsertionPoint(&CB));
          Value *ID = DFSF.getIDFor(&CB);
          Value *V0 = DFSF.tryConvertToIntTy(
              IRB, CB.getOperand(0), DFSF.DFS.Int64Type);
          Value *V1 = DFSF.tryConvertToIntTy(
              IRB, CB.getOperand(1), DFSF.DFS.Int64Type);
          if (V0 && V1) {
            Value *Shadow = DFSF.getShadow(&CB);
            addCall(IRB, DFSF.DFS.DFSanLogBinaryVarVarFn,
                    {ID, V0, V1, Shadow});
          }
        }
      }
      break;

    // Overflow-checked arithmetic: __builtin_{add,sub,mul}_overflow lower
    // to llvm.*.with.overflow returning {iN, i1}, read back through
    // extractvalue.  Nothing below logs the call, so a tainted result had
    // no expression and the parser (-resilient) dropped the write: every
    // number git__strntol64 parses in libgit2 came out as a constant.  Log
    // the two data operands like a BinaryOperator (same reasoning as fshl
    // above) so IrToZ3::visitExtractValueInst can rebuild the arithmetic
    // with untainted operands resolved from the deps map.
    case Intrinsic::sadd_with_overflow:
    case Intrinsic::uadd_with_overflow:
    case Intrinsic::ssub_with_overflow:
    case Intrinsic::usub_with_overflow:
    case Intrinsic::smul_with_overflow:
    case Intrinsic::umul_with_overflow:
      if (propagatesTaint(&CB)) {
        DFSF.markForLogging(CB.getOperand(0));
        DFSF.markForLogging(CB.getOperand(1));
        Value *S0 = DFSF.getShadow(CB.getOperand(0));
        Value *S1 = DFSF.getShadow(CB.getOperand(1));
        if (S0 != S1 && !isa<Constant>(CB.getOperand(0)) &&
            !isa<Constant>(CB.getOperand(1))) {
          IRBuilder<> IRB(DFSF.getNextInsertionPoint(&CB));
          Value *ID = DFSF.getIDFor(&CB);
          Value *V0 = DFSF.tryConvertToIntTy(
              IRB, CB.getOperand(0), DFSF.DFS.Int64Type);
          Value *V1 = DFSF.tryConvertToIntTy(
              IRB, CB.getOperand(1), DFSF.DFS.Int64Type);
          if (V0 && V1) {
            // The call's shadow is an aggregate ({iN, i1}); the log
            // function takes a primitive label.
            Value *Shadow =
                DFSF.collapseToPrimitiveShadow(DFSF.getShadow(&CB),
                                               IRB.GetInsertPoint());
            addCall(IRB, DFSF.DFS.DFSanLogBinaryVarVarFn,
                    {ID, V0, V1, Shadow});
          }
        }
      }
      break;

    default:
      LLVM_DEBUG(errs() << "\t\tSkipping unsupported intrinsic: "
                        << func->getName() << "\n");
      break;
  }

  return true; // Handled
}

DFSanVisitorLogger::CallContext
DFSanVisitorLogger::determineCallContext(CallBase &CB, Function *func,
                                         FunctionType *FT) {
  CallContext ctx;

  if (!func) {
    LLVM_DEBUG(errs() << "\tFunction pointer call\n");

    // For function pointers we don't have to worry about DFSan changing the
    // function signature to pass extra arguments with the taint information
    ctx.numArgs = FT->getNumParams();

    // We have no way to know if the function pointer is to an instrumented or
    // uninstrumented call so we have to add argument ID information to TLS and
    // set up the load from the return TLS variable. Fortunately, if the
    // function is uninstrumented, the argument info will be unused, and the
    // return TLS will not be logged since the return value won't be tainted.
    ctx.addArgsToTLS = true;
    ctx.isInstrumented = true;

    return ctx;
  }

  // Need to check this (which is basically equivalent to checking if the
  // function has a custom wrapper) before checking if the called function is
  // instrumented because the wrapper function itself is instrumented. It's a
  // bit hacky, but since we don't store information about the wrapped function
  // this is the best we can do.
  if (DFSF.DFS.WrappedFnsInfo.count(func)) {
    LLVM_DEBUG(errs() << "\tCustom wrapper call to '"
                      << func->getName() << "'\n");
    ctx.numArgs = DFSF.DFS.WrappedFnsInfo[func];
    ctx.addOpIDToTLS = true;
    // XXX: We don't actually use the TLS ids in custom wrappers anymore,
    // but changing this is a huge rabbit hole so someone should deal with
    // it later
    ctx.addArgsToTLS = true;
  } else if (DFSF.DFS.isInstrumented(func)) {
    LLVM_DEBUG(errs() << "\tInstrumented function call to '"
                      << func->getName() << "'\n");
    ctx.numArgs = FT->getNumParams();
    ctx.addArgsToTLS = true;
    ctx.isInstrumented = true;
  } else {
    LLVM_DEBUG(errs() << "\tDirect call to '" << func->getName() << "'\n");
    ctx.numArgs = FT->getNumParams();
  }

  return ctx;
}

// The call's log id: the one its return-value logging assigned, or a fresh
// one.  logReturnValue reuses it so the call never gets two ids.
uint64_t DFSanVisitorLogger::callID(CallBase &CB) {
  auto It = DFSF.DFS.LoggedInstructions.find(&CB);
  return It != DFSF.DFS.LoggedInstructions.end() ? It->second
                                                  : DFSF.assignIDTo(&CB);
}

// -dfsan-arg-implicit: log one ARG_IMPLICIT per carried argument before the
// call (see DFSanFunction::implicitArgShadow).
void DFSanVisitorLogger::logImplicitArgs(CallBase &CB) {
  auto ImplIt = DFSF.ImplicitArgs.find(&CB);
  if (ImplIt == DFSF.ImplicitArgs.end())
    return;
  IRBuilder<> IRB(&CB);
  Value *ID = ConstantInt::get(DFSF.DFS.Int64Type, callID(CB));
  for (auto &Info : ImplIt->second) {
    Value *ArgV = CB.getArgOperand(Info.ArgNo);
    uint64_t Size = CB.getDataLayout().getTypeStoreSize(ArgV->getType());
    Value *Val64 = DFSF.tryConvertToIntTy(IRB, ArgV, DFSF.DFS.Int64Type);
    Value *BrIDs[4];
    uint64_t DirMask = 0;
    for (unsigned K = 0; K < 4; ++K) {
      uint64_t IDVal = 0;
      if (K < Info.Branches.size()) {
        Instruction *BI = Info.Branches[K].first;
        auto It = DFSF.DFS.LoggedInstructions.find(BI);
        IDVal = It != DFSF.DFS.LoggedInstructions.end() ? It->second
                                                         : DFSF.assignIDTo(BI);
        if (Info.Branches[K].second)
          DirMask |= (uint64_t)1 << K;
        DFSF.markForLogging(selectingCondition(BI));
      }
      BrIDs[K] = ConstantInt::get(DFSF.DFS.Int64Type, IDVal);
    }
    Value *ShadowToLog =
        DFSF.collapseToPrimitiveShadow(Info.Shadow, IRB.GetInsertPoint());
    addCall(IRB, DFSF.DFS.DFSanLogArgImplicitFn,
            {ID, ConstantInt::get(DFSF.DFS.Int64Type, Info.ArgNo), Val64,
             ConstantInt::get(DFSF.DFS.Int64Type, Info.Other),
             ConstantInt::get(DFSF.DFS.Int64Type, Info.NOther),
             ConstantInt::get(DFSF.DFS.Int64Type, Size), BrIDs[0], BrIDs[1],
             BrIDs[2], BrIDs[3], ConstantInt::get(DFSF.DFS.Int64Type, DirMask),
             ShadowToLog});
  }
}

void DFSanVisitorLogger::saveArgsToTLS(CallBase &CB, IRBuilder<> &IRB,
                                       unsigned numArgs) {
  if (numArgs == 0)
    return;

  IRB.SetInsertPoint(&CB);

  auto curr = CB.arg_begin();
  for (unsigned n = 0; n < numArgs; ++n, ++curr) {
    LLVM_DEBUG(errs() << "\tProcessing argument " << n << "\n");

    Value *ArgID = DFSF.getOperandID(*curr);
    // -dfsan-arg-implicit: the callee's ARGUMENT message finds the ite built
    // from ARG_IMPLICIT by the call's id (see logImplicitArgs).
    auto ImplIt = DFSF.ImplicitArgs.find(&CB);
    if (ImplIt != DFSF.ImplicitArgs.end())
      for (auto &Info : ImplIt->second)
        if (Info.ArgNo == n)
          ArgID = ConstantInt::get(DFSF.DFS.Int64Type, callID(CB));
    Value *TLSPos = IRB.CreateConstGEP2_64(
      DFSF.DFS.ArgIDTLSTy, DFSF.DFS.ArgIDTLS, 0, n);
    IRB.CreateStore(ArgID, TLSPos);
  }
}

void DFSanVisitorLogger::saveOpIDToTLS(CallBase &CB, IRBuilder<> &IRB) {
  LLVM_DEBUG(errs() << "\tGetting ID for custom wrapper and saving it to our "
                    << "TLS var\n");
  Value *OpID = DFSF.getIDFor(&CB);
  IRB.CreateStore(OpID, DFSF.DFS.OpIDTLS);
}

void DFSanVisitorLogger::logReturnValue(CallBase &CB, IRBuilder<> &IRB) {
  Value *Shadow = DFSF.getShadow(&CB);
  if (Shadow == DFSF.DFS.getZeroShadow(&CB)) {
    LLVM_DEBUG(errs() << "\tFunction call not tainted\n");
    return;
  }

  LLVM_DEBUG(errs() << "\tLogging return instruction\n");

  Value *ID = ConstantInt::get(DFSF.DFS.Int64Type, callID(CB));

  // Set insertion point after shadow instruction if it exists
  if (Instruction *ShadowInst = dyn_cast<Instruction>(Shadow)) {
    IRB.SetInsertPoint(ShadowInst->getNextNode());
  } else {
    IRB.SetInsertPoint(&CB);
  }

  Value *ShadowToLog = DFSF.collapseToPrimitiveShadow(
    Shadow, IRB.GetInsertPoint());

  // We use the shadow value for the return instruction in the log call, so we
  // need to add our code *after* the shadow has been read in. This way, all of
  // the shadow's dependencies are properly dominated.
  IRB.SetInsertPoint(
    DFSF.getFirstCommonInsertionPoint(CB.getParent(), &CB, ShadowToLog));

  Value *ReturnID = IRB.CreateLoad(DFSF.DFS.Int64Type, DFSF.DFS.RetvalIDTLS);
  addCall(IRB, DFSF.DFS.DFSanLogReturnFn, { ID, ReturnID, ShadowToLog });
}

void DFSanVisitorLogger::visitCallBase(CallBase &CB) {
  LLVM_DEBUG(errs() << "CallBase: " << CB << "\n");

  // Early exits
  if (shouldSkipCall(CB))
    return;

  IRBuilder<> IRB(&CB);

  // Handle special named functions
  if (Function *Callee = CB.getCalledFunction()) {
    handleSpecialFunctions(CB, IRB, Callee->getName());

    // Skip our own functions
    if (DFSF.DFS.FnsToIgnore.count(Callee)) {
      LLVM_DEBUG(errs() << "\tNot processing call to our own function "
                        << Callee->getName() << "\n");
      return;
    }

    // Handle intrinsics
    if (handleIntrinsic(CB, Callee))
      return;
  }

  // Determine call context
  FunctionType *FT = CB.getFunctionType();
  Function *func = CB.getCalledFunction();
  CallContext ctx = determineCallContext(CB, func, FT);

  LLVM_DEBUG(errs() << "\tHave " << ctx.numArgs << " arguments\n");

  if (ctx.isInstrumented && func)
    logImplicitArgs(CB);

  // Save arguments to TLS if needed
  if (ctx.addArgsToTLS) {
    // XXX: Figure out if we need to worry about vararg function calls
    saveArgsToTLS(CB, IRB, ctx.numArgs);

    if (ctx.addOpIDToTLS) {
      // Also generate an ID that the custom wrapper can use if it needs to log
      // its own instruction. Make sure that AddOpIDToTLS is never True for
      // instrumented functions, or we will end up generating two IDs for this
      // callsite.
      saveOpIDToTLS(CB, IRB);
    }
  }

  // Early exit for void returns
  if (FT->isVoidTy())
    return;

  // Log ID from TLS var for return value if instrumented
  if (ctx.isInstrumented) {
    logReturnValue(CB, IRB);
  }
}

void DFSanVisitorLogger::visitAllocaInst(AllocaInst &AL) {
  if (!shouldProcess(&AL))
    return;

  LLVM_DEBUG(errs() << "AllocaInst:" << AL << "\n");

  if (AL.isStaticAlloca()) {
    Type *ALType = AL.getAllocatedType();
    if (ALType->isStructTy()) {
      // For structs we traverse them to figure out if they actually have
      // buffers in them. If they don't, then we don't log them.
      if (!typeHasArrays(ALType)) {
        LLVM_DEBUG(errs()
                   << "\tNot logging local struct without static buffers\n");
        return;
      }
    } else if (!ALType->isArrayTy()) {
      LLVM_DEBUG(errs()
                 << "\tNot logging non-struct, non-array static alloca\n");
      return;
    }
  }

  IRBuilder<> IRB(DFSF.getNextInsertionPoint(&AL));

  Value *Addr = IRB.CreatePointerCast(&AL, DFSF.DFS.IntptrTy);
  Value *ID = DFSF.getIDFor(&AL);

  if (AL.isStaticAlloca()) {
    addCall(IRB, DFSF.DFS.DFSanLogAllocFn, {ID, Addr});
    return;
  }

  if (AL.getNumOperands() != 1) {
    errs() << "Found dynamic alloc without a specified size. This should not "
           << "be possible in C. Offending alloc: " << AL << "\n";
    errs() << "NumOperands = " << AL.getNumOperands() << "\n";
    exit(EXIT_FAILURE);
  }

  Value *Size =
      DFSF.tryConvertToIntTy(IRB, AL.getOperand(0), DFSF.DFS.Int64Type);

  if (!Size) {
    errs() << "Found non-int, non-ptr size for dynamic alloc. This should not"
           << " be possible. Offending alloc: " << AL << "\n";
    exit(EXIT_FAILURE);
  }

  addCall(IRB, DFSF.DFS.DFSanLogDynAllocFn, { ID, Addr, Size });
}

// Marks each scalar value inserted into an aggregate for logging. This ensures
// that arguments flowing through insertvalue chains land in ArgsToLog so that
// logMarkedArguments() emits dfsan_log_argument for them. Without this,
// arguments used exclusively in insertvalue instructions are invisible to the
// logger and the parser's return__process chain walk finds no Ops for them.
void DFSanVisitorLogger::visitInsertValueInst(InsertValueInst &IVI) {
  if (!shouldProcess(&IVI))
    return;

  Value *InsertedVal = IVI.getInsertedValueOperand();
  if (InsertedVal->getType()->isIntegerTy() ||
      InsertedVal->getType()->isPointerTy()) {
    DFSF.markForLogging(InsertedVal);
  }
}

// Sets up a store on our TLS variable so the ID of the return instruction is
// saved there. This is only done if there is a return value and that value is
// possibly tainted.
//
// visitCallSite has code to read back the ID from the return TLS variable.
//
// Regardless of the hows and whys of the return, we add a fnEnd here.
void DFSanVisitorLogger::visitReturnInst(ReturnInst &RI) {
  // TODO: Figure out what to do with these
  if (RI.getReturnValue() && isAMustTailRetVal(RI.getReturnValue())) {
    DEBUG_WITH_TYPE("DFSAN_FIXME",
      errs() << "\tFIXME: Encountered a musttail call ret value, "
             << "don't know what to do\n");
    return;
  }

  IRBuilder<> IRB(&RI);
  addCall(IRB, DFSF.DFS.DFSanLogFnEndFn, { DFSF.getFunctionID() });

  if (!shouldProcess(&RI))
    return;

  LLVM_DEBUG(errs() << "ReturnInst:" << RI << "\n");

  Value *ret = RI.getReturnValue();
  if (!ret)
    return;

  // Note that if ret is an Argument, this will insert code to load the shadow
  // at runtime, and then the callback will check if there's taint transfer or
  // not before logging the instruction.
  Value *Shadow = DFSF.getShadow(ret);
  if (Shadow == DFSF.DFS.getZeroShadow(ret))
    return;

  Value *ReturnID = DFSF.getOperandID(ret);
  if (ReturnID == DFSF.DFS.NoOperandID) {
    // XXX: This may happen with globals. Need to find out if any other cases.
    DEBUG_WITH_TYPE("DFSAN_FIXME",
      errs() << "\tFIXME: Non-instruction return value '" << *ret
             << "' type '" << *ret->getType()
             << "' should we be here?\n\t>> " << RI << "\n"
    );
  }

  IRB.CreateStore(ReturnID, DFSF.DFS.RetvalIDTLS);
}

// If we resume from a function, we still want to log a fnEnd
// XXX: Make sure this actually works
void DFSanVisitorLogger::visitResumeInst(ResumeInst &RI) {
  IRBuilder<> IRB(&RI);
  addCall(IRB, DFSF.DFS.DFSanLogFnEndFn, { DFSF.getFunctionID() });
}

// The DFSan code assumes that memcpy and memmove always transfer taint so we
// do the same and always log them.
//
// XXX: Can we get the src shadow the same way as DFSan does and pass that to
// the logging code so that we don't log calls which are reading from untainted
// memory? I guess the problem there is we would need to traverse all the
// source memory to see if any of it is tainted, and if there are multiple
// labels we would need to transfer those too. We may need to do this anyway to
// support situations where there's a MemTransfer and only part of the source
// memory is tainted.
//
// XXX: Do we need to log whether it's a memmove or a memcpy?
// If yes, we can use isa<MemCpyInst> and isa<MemMoveInst>
//
void DFSanVisitorLogger::visitMemTransferInst(MemTransferInst &MI) {
  if (!shouldProcess(&MI))
    return;

  LLVM_DEBUG(errs() << "MemTransferInstr: " << MI << "\n");

  // Insert logging code before the memtransfer instruction in case the
  // memtransfer is bad and destroys our instrumentation (e.g. a buffer
  // overflow).
  IRBuilder<> IRB(&MI);

  Value *Dest = MI.getDest();
  Value *Src = MI.getSource();
  Value *Len = MI.getLength();

  Value *DestForLog = IRB.CreatePointerCast(Dest, DFSF.DFS.IntptrTy);
  Value *SrcForLog = IRB.CreatePointerCast(Src, DFSF.DFS.IntptrTy);
  Value *LenForLog = IRB.CreateIntCast(Len, DFSF.DFS.Int64Type, true);
  ConstantInt *Width = ConstantInt::get(DFSF.DFS.Int64Type, 1);
  Value *ID = DFSF.getIDFor(&MI);

  Value *DestShadow = DFSF.getShadow(MI.getDest());
  Value *LenShadow = DFSF.getShadow(MI.getLength());
  Value *SrcShadow = DFSF.getShadow(MI.getSource());

  addCall(IRB, DFSF.DFS.DFSanLogMemTransferFn,
          {ID, DestForLog, SrcForLog, LenForLog, Width, DestShadow, SrcShadow,
           LenShadow});

  // Make sure we have info to access these at parse time when looking for
  // memtransfer sinks.
  DFSF.markForLogging(Dest);
  DFSF.markForLogging(Src);
  DFSF.markForLogging(Len);
}

void DFSanVisitorLogger::visitMemSetInst(MemSetInst &MI) {
  if (!shouldProcess(&MI)) {
    return;
  }

  LLVM_DEBUG(errs() << "MemSetInstr: " << MI << "\n");

  IRBuilder<> IRB(DFSF.getNextInsertionPoint(&MI));

  Value *Dest = IRB.CreatePointerCast(MI.getDest(), DFSF.DFS.IntptrTy);
  Value *Len = IRB.CreateIntCast(MI.getLength(), DFSF.DFS.Int64Type, true);
  ConstantInt *Width = ConstantInt::get(DFSF.DFS.Int64Type, 1);
  Value *ID = DFSF.getIDFor(&MI);

  Value *Shadow = DFSF.getShadow(MI.getValue());

  addCall(IRB, DFSF.DFS.DFSanLogMemSetFn, { ID, Dest, Len, Width, Shadow });
  DFSF.markForLogging(MI.getValue());
}

// Log a Branch ('br') Instruction which uses tainted data in its conditional.
// If the branch is unconditional or at compile time we know that the
// instruction doesn't use tainted data for its conditional then nothing is
// done.
//
// Otherwise, code is added *before* the instruction to call "dfsan_log_branch"
// with information about the branch, including the ID for the conditional
// instruction and its actual value (a boolean).
void DFSanVisitorLogger::visitBranchInst(BranchInst &BI) {
  if (!shouldProcess(&BI))
    return;

  LLVM_DEBUG(errs() << "Branch: " << BI << "\n");

  if (BI.isUnconditional())
    return;

  Value *Cond = BI.getCondition();
  if (!Cond)
    return;

  Value *Shadow = DFSF.getShadow(Cond);
  if (Shadow == DFSF.DFS.getZeroShadow(Cond))
    return;

  Value *ID = DFSF.getIDFor(&BI);

  // Need to log the branch *before* it happens as it's
  // a terminator instruction.
  IRBuilder<> IRB(&BI);

  addCall(IRB, DFSF.DFS.DFSanLogBranchFn, { ID, Cond, Shadow });
  DFSF.markForLogging(Cond);
}

// Log a Switch instruction which uses tainted data in its conditional.
// If, for some reason, the switch is unconditional, it will not be logged.
//
// Otherwise, we log the id for the conditional instruction, its actual value,
// and all possible values that it could take.
void DFSanVisitorLogger::visitSwitchInst(SwitchInst &SI) {
  if (!shouldProcess(&SI))
    return;

  LLVM_DEBUG(errs() << "Switch: " << SI << "\n");

  Value *Cond = SI.getCondition();
  if (!Cond)
    return;

  if (!SI.getNumCases())
    return;

  Value *Shadow = DFSF.getShadow(Cond);
  if (Shadow == DFSF.DFS.getZeroShadow(Cond))
    return;

  // Need to log the switch *before* it happens as it's a terminator instruction
  IRBuilder<> IRB(&SI);

  Value *ID = DFSF.getIDFor(&SI);

  Value *CastCond = IRB.CreateIntCast(Cond, DFSF.DFS.Int64Type,
                                      /* isSigned = */ true);

  addCall(IRB, DFSF.DFS.DFSanLogSwitchFn, { ID, CastCond, Shadow });
  DFSF.markForLogging(Cond);
}

void DFSanVisitorLogger::visitSelectInst(SelectInst &SI) {
  if (!shouldProcess(&SI))
    return;

  LLVM_DEBUG(errs() << "Select: " << SI << "\n");

  // XXX: We don't support vector selects just yet
  if (SI.getType()->isVectorTy()) {
    DEBUG_WITH_TYPE("DFSAN_FIXME",
        errs() << "\tFIXME: Vector select, don't know what to do\n"
    );
    return;
  }

  Value *Cond = SI.getCondition();
  if (!Cond)
    return;

  // With logging enabled, the shadow for a select only depends on its values,
  // not its condition. For manipulating the direction that the select takes we
  // need to know if the condition is tainted.
  Value *Shadow = DFSF.getShadow(&SI);
  Value *CondShadow = DFSF.getShadow(Cond);

  if ((Shadow == DFSF.DFS.getZeroShadow(&SI)) &&
      (CondShadow == DFSF.DFS.getZeroShadow(Cond))) {
    return;
  }

  IRBuilder<> IRB(DFSF.getNextInsertionPoint(&SI));

  Value *TrueVal = SI.getTrueValue();
  Value *FalseVal = SI.getFalseValue();
  Value *TrueVal64 = DFSF.tryConvertToIntTy(IRB, TrueVal, DFSF.DFS.Int64Type);
  Value *FalseVal64 = DFSF.tryConvertToIntTy(IRB, FalseVal, DFSF.DFS.Int64Type);
  if (!(TrueVal64 && FalseVal64)) {
    return;
  }

  Value *ID = DFSF.getIDFor(&SI);

  addCall(IRB, DFSF.DFS.DFSanLogSelectFn,
          { ID, TrueVal64, FalseVal64, Cond, CondShadow, Shadow });
  DFSF.markForLogging(FalseVal);
  DFSF.markForLogging(TrueVal);
  DFSF.markForLogging(Cond);
}

// Catch all visitor function. Used to report on Instructions which, perhaps,
// we should be handling.
void DFSanVisitorLogger::visitInstruction(Instruction &I) {
  if (!shouldProcess(&I))
    return;

  LLVM_DEBUG(errs() << "Unhandled instruction: " << I << "\n");

#if 0
  assert(!DFSF.DFS.LoggedInstructions.count(&I));

  errs() << I << "\n";

  for (User::op_iterator i = I.op_begin(), e = I.op_end(); i != e; ++i) {
    if (Instruction *op = dyn_cast<Instruction>(i)) {
      errs() << "\t" << *op << ": " << DFSF.DFS.LoggedInstructions[op] << "\n";
    } else if (Constant *c = dyn_cast<Constant>(i)) {
      errs() << "\t  Constant " << *c << "\n";
    } else if (Argument *a = dyn_cast<Argument>(i)) {
      errs() << "\t  Argument " << *a << "\n";
    } else if (GlobalValue *g = dyn_cast<GlobalValue>(i)) {
      errs() << "\t  Global " << *g << "\n";
    } else {
      errs() << "\t  Got a foobar operand " << *i << "\n";
    }
  }
#endif
}
