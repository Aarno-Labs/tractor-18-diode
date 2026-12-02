//===- DataFlowLogger.h - DFSan instruction logging visitor ---------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
/// \file
/// This file declares DFSanVisitorLogger, an InstVisitor that generates
/// logging instrumentation for DataFlowSanitizer.
///
/// The logger visits instructions that propagate taint and generates calls to
/// external runtime functions (dfsan_log_*) to record the propagation for
/// symbolic execution and taint tracking.
//
//===----------------------------------------------------------------------===//

#ifndef LIB_TRANSFORMS_INSTRUMENTATION_DATAFLOWLOGGER_H
#define LIB_TRANSFORMS_INSTRUMENTATION_DATAFLOWLOGGER_H

#include "llvm/IR/InstVisitor.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"

using namespace llvm;

// Forward declarations for internal DFSan classes
// Note: This header is meant to be included inside the anonymous namespace
// in DataFlowSanitizer.cpp, so these forward declarations refer to types
// in that same namespace
class DataFlowSanitizer;
struct DFSanFunction;

// Instruction Visitor which generates code to log instructions which propagate
// taint. The actual logging happens in outside functions linked at runtime
// (see DFSanLog* Functions in DataFlowSanitizer class).
class DFSanVisitorLogger : public InstVisitor<DFSanVisitorLogger> {
  DFSanFunction &DFSF;

  bool propagatesTaint(Instruction *I);
  inline bool shouldProcess(Instruction *I);

  inline void addCall(IRBuilder<> &IRB, FunctionCallee &Fn,
                      ArrayRef<Value *> Args);

  // --- Helper methods for visitCallBase ---
  bool shouldSkipCall(const CallBase &CB);
  void handleSpecialFunctions(CallBase &CB, IRBuilder<> &IRB,
                              StringRef CalleeName);
  bool handleIntrinsic(CallBase &CB, Function *func);

  struct CallContext {
    unsigned numArgs;
    bool addArgsToTLS;
    bool addOpIDToTLS;

    // Use a variable for this instead of calling isInstrumented because for
    // custom wrappers the isInstrumented call cannot be trusted: We'd be asking
    // whether the wrapper itself is instrumented, and not whether the wrapped
    // function was instrumented.
    bool isInstrumented;

    CallContext()
      : numArgs(0), addArgsToTLS(false),
        addOpIDToTLS(false), isInstrumented(false) {}
  };

  CallContext determineCallContext(CallBase &CB, Function *func,
                                   FunctionType *FT);
  void saveArgsToTLS(CallBase &CB, IRBuilder<> &IRB, unsigned numArgs);
  uint64_t callID(CallBase &CB);
  void logImplicitArgs(CallBase &CB);
  void saveOpIDToTLS(CallBase &CB, IRBuilder<> &IRB);
  void logReturnValue(CallBase &CB, IRBuilder<> &IRB);
  // ----------------------------------------
  
  // --- Helper method for ctype pattern detection ---
  bool tryLogCtypePattern(BinaryOperator &BO, IRBuilder<> &IRB);

  public:
    DFSanVisitorLogger(DFSanFunction &DFSF) : DFSF(DFSF) {}

    void visitLoadInst(LoadInst &LI);
    void visitStoreInst(StoreInst &SI);
    void visitInstruction(Instruction &I);
    void visitCallBase(CallBase &CB);
    void visitReturnInst(ReturnInst &RI);
    void visitMemTransferInst(MemTransferInst &MI);
    void visitMemSetInst(MemSetInst &MI);
    void visitBranchInst(BranchInst &BI);
    void visitSelectInst(SelectInst &BI);
    void visitSwitchInst(SwitchInst &SI);
    void visitBinaryOperator(BinaryOperator &BO);
    void visitICmpInst(ICmpInst &CI);
    void visitFCmpInst(FCmpInst &CI);
    void visitCastInst(CastInst &CI);
    void visitBinaryAnything(Instruction &I);
    void visitResumeInst(ResumeInst &RI);
    void visitGetElementPtrInst(GetElementPtrInst &GEP);
    void visitAllocaInst(AllocaInst &I);
    void visitInsertValueInst(InsertValueInst &IVI);
};

#endif // LIB_TRANSFORMS_INSTRUMENTATION_DATAFLOWLOGGER_H
