//===- DataFlowSanitizerLoggingInit.inc - Custom logging methods ---------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
/// \file
/// This file contains all custom logging methods that augment the
/// DataFlowSanitizer class. These methods implement symbolic logging
/// functionality for taint tracking.
///
/// This code is maintained separately to clearly delineate custom logging
/// functionality from the core DFSan implementation.
//
//===----------------------------------------------------------------------===//

// This file is included in DataFlowSanitizer.cpp after the class definition.
// It provides implementations of all custom logging methods:
// - initializeLoggingTypes(): Sets up types and FunctionTypes for logging
// - initializeSymbolicLoggingFunctions(): Registers runtime logging functions
// - setUpModuleLogID(): Assigns unique IDs to modules for logging
// - logGlobals(): Logs global variables with arrays/buffers
// - buildLibfuzzerWrapper(): Creates a wrapper for libfuzzer entry points
//
// Note: This file assumes "using namespace llvm;" is in effect and that
// this is included within the same namespace context as DataFlowSanitizer.

void DataFlowSanitizer::initializeLoggingTypes() {
  Type *VoidTy = Type::getVoidTy(*Ctx);
  UInt32Type = IntegerType::get(*Ctx, 32);
  Int64Type = IntegerType::get(*Ctx, 64);
  BoolType = IntegerType::get(*Ctx, 1);
  Int64PtrTy = PointerType::getUnqual(Int64Type);
  Int32PtrTy = PointerType::getUnqual(UInt32Type);
  Int8PtrTy = PointerType::getUnqual(IntegerType::get(*Ctx, 8));
  NoOperandID = ConstantInt::get(Int64Type, 0);

  // We only log primitives -- we aren't logging arrays or structs, just ints
  // and pointers
  Type *ShadowTy = PrimitiveShadowTy;

  // Define all logging function types in one place using X-macro pattern.
  // To add a new logging function type, just add one line here with the
  // format: X(VariableName, arg1_type, arg2_type, ...)
#define LOGGING_FUNCTION_TYPES(X) \
  X(DFSanLogLoadFnTy, Int64Type, IntptrTy, Int64Type, ShadowTy, ShadowTy) \
  X(DFSanLogStoreFnTy, Int64Type, IntptrTy, ShadowTy, ShadowTy) \
  X(DFSanLogMemTransferFnTy, Int64Type, IntptrTy, IntptrTy, Int64Type, \
    Int64Type, ShadowTy, ShadowTy, ShadowTy) \
  X(DFSanLogMemSetFnTy, Int64Type, IntptrTy, Int64Type, Int64Type, \
    ShadowTy) \
  X(DFSanLogSelectFnTy, Int64Type, Int64Type, Int64Type, BoolType, \
    ShadowTy, ShadowTy) \
  X(DFSanLogArgumentFnTy, Int64Type, Int64Type, Int64Type, ShadowTy) \
  X(DFSanLogDepFnTy, Int64Type, Int64Type, ShadowTy) \
  X(DFSanLogReturnFnTy, Int64Type, Int64Type, ShadowTy) \
  X(DFSanLogPHINodeFnTy, Int64Type, Int64Type, ShadowTy) \
  X(DFSanLogBranchFnTy, Int64Type, BoolType, ShadowTy) \
  X(DFSanLogSwitchFnTy, Int64Type, Int64Type, ShadowTy) \
  X(DFSanLogBinaryVarVarFnTy, Int64Type, Int64Type, Int64Type, ShadowTy) \
  X(DFSanLogGEPFnTy, Int64Type, Int64PtrTy, UInt32Type, ShadowTy) \
  X(DFSanLogAllocFnTy, Int64Type, IntptrTy) \
  X(DFSanLogDynAllocFnTy, Int64Type, IntptrTy, Int64Type) \
  X(DFSanLogLoopStartFnTy, Int64Type) \
  X(DFSanLogFnStartFnTy, Int64Type) \
  X(DFSanLogFnEndFnTy, Int64Type) \
  X(DFSanLogLibfuzzerEntryPointFnTy, Int8PtrTy, Int64Type) \
  X(DFSanLogSetJmpFnTy, Int64Type) \
  X(DFSanLogCtypeFnTy, Int64Type, Int64Type, ShadowTy) \
  X(DFSanLogPHIImplicitFnTy, Int64Type, Int64Type, Int64Type, BoolType, \
    ShadowTy) \
  X(DFSanLogStoreImplicitFnTy, Int64Type, IntptrTy, Int64Type, Int64Type, \
    Int64Type, Int64Type, Int64Type, Int64Type, Int64Type, ShadowTy) \
  X(DFSanLogArgImplicitFnTy, Int64Type, Int64Type, Int64Type, Int64Type, \
    Int64Type, Int64Type, Int64Type, Int64Type, Int64Type, Int64Type, \
    Int64Type, ShadowTy)

  // Initialize all to nullptr
#define INIT_TO_NULL(name, ...) name = nullptr;
  LOGGING_FUNCTION_TYPES(INIT_TO_NULL)
#undef INIT_TO_NULL

  // If logging is enabled, create the actual function types
  if (!ClDisableSymbolicLogging) {
#define CREATE_FN_TYPE(name, ...) \
    name = FunctionType::get(VoidTy, {__VA_ARGS__}, /*isVarArg=*/false);
    LOGGING_FUNCTION_TYPES(CREATE_FN_TYPE)
#undef CREATE_FN_TYPE
  }

#undef LOGGING_FUNCTION_TYPES
}

void DataFlowSanitizer::initializeSymbolicLoggingFunctions(Module &M) {
  if (!ClDisableSymbolicLogging) {
#define getFn(Var, FnName, FnTy, ...)                                        \
  do {                                                                       \
    {                                                                        \
      AttributeList AL;                                                      \
      AL = AL.addFnAttribute(M.getContext(), Attribute::NoUnwind);           \
      int params[] = {-1, ##__VA_ARGS__};                                    \
      for (size_t i = 1; i < sizeof(params) / sizeof(params[0]); ++i) {      \
        AL = AL.addParamAttribute(M.getContext(), params[i],                 \
                                  Attribute::ZExt);                          \
      }                                                                      \
      Var = Mod->getOrInsertFunction(FnName, FnTy, AL);                      \
      Function *__F = cast<Function>(Var.getCallee()->stripPointerCasts()); \
      __F->setCallingConv(CallingConv::Fast);                                \
      DFSanRuntimeFunctions.insert(__F);                                     \
    }                                                                        \
  } while (0)

    getFn(DFSanLogLoadFn, "dfsan_log_load", DFSanLogLoadFnTy,
          /* ShadowTy */ 3, /* ShadowTy */ 4);
    getFn(DFSanLogStoreFn, "dfsan_log_store", DFSanLogStoreFnTy,
          /* ShadowTy */ 2, /* ShadowTy */ 3);
    getFn(DFSanLogMemTransferFn, "dfsan_log_memtransfer",
          DFSanLogMemTransferFnTy,
          /* ShadowTy */ 5, /* ShadowTy */ 6, /* ShadowTy */ 7);
    getFn(DFSanLogMemSetFn, "dfsan_log_memset", DFSanLogMemSetFnTy,
          /* ShadowTy */ 4);
    getFn(DFSanLogSelectFn, "dfsan_log_select", DFSanLogSelectFnTy,
          /* BoolType */ 3, /* ShadowTy */ 4, /* ShadowTy */ 5);
    getFn(DFSanLogReturnFn, "dfsan_log_return", DFSanLogReturnFnTy,
          /* ShadowTy */ 2);
    getFn(DFSanLogPHINodeFn, "dfsan_log_phi_node", DFSanLogPHINodeFnTy,
          /* ShadowTy */ 2);
    getFn(DFSanLogBranchFn, "dfsan_log_branch", DFSanLogBranchFnTy,
          /* BoolType */ 1, /* ShadowTy */ 2);
    getFn(DFSanLogSwitchFn, "dfsan_log_switch", DFSanLogSwitchFnTy,
          /* ShadowTy */ 2);
    getFn(DFSanLogArgumentFn, "dfsan_log_argument", DFSanLogArgumentFnTy,
          /* ShadowTy */ 3);
    getFn(DFSanLogDepFn, "dfsan_log_dep", DFSanLogDepFnTy,
          /* ShadowTy */ 2);
    getFn(DFSanLogLoopStartFn, "dfsan_log_loop_start", DFSanLogLoopStartFnTy);
    getFn(DFSanLogBinaryVarVarFn, "dfsan_log_binary_or_cmp",
          DFSanLogBinaryVarVarFnTy,
          /* ShadowTy */ 3);
    getFn(DFSanLogGEPFn, "dfsan_log_gep", DFSanLogGEPFnTy,
          /* ShadowTy */ 3);
    getFn(DFSanLogFnStartFn, "dfsan_log_fn_start", DFSanLogFnStartFnTy);
    getFn(DFSanLogFnEndFn, "dfsan_log_fn_end", DFSanLogFnEndFnTy);
    getFn(DFSanLogAllocFn, "dfsan_log_alloc", DFSanLogAllocFnTy);
    getFn(DFSanLogDynAllocFn, "dfsan_log_dyn_alloc", DFSanLogDynAllocFnTy);
    getFn(DFSanLogLibfuzzerEntryPointFn, "dfsan_log_libfuzzer_entrypoint",
          DFSanLogLibfuzzerEntryPointFnTy);
    getFn(DFSanLogSetJmpFn, "dfsan_log_setjmp", DFSanLogSetJmpFnTy);
    getFn(DFSanLogCtypeFn, "dfsan_log_ctype", DFSanLogCtypeFnTy,
          /* ShadowTy */ 2);
    getFn(DFSanLogPHIImplicitFn, "dfsan_log_phi_implicit",
          DFSanLogPHIImplicitFnTy, /* BoolType */ 3, /* ShadowTy */ 4);
    // (id, addr, value, size, br0, br1, br2, br3, dirmask, label)
    getFn(DFSanLogStoreImplicitFn, "dfsan_log_store_implicit",
          DFSanLogStoreImplicitFnTy, /* ShadowTy */ 9);
    // (id, argno, value, other, n_other, size, br0, br1, br2, br3, dirmask,
    //  label)
    getFn(DFSanLogArgImplicitFn, "dfsan_log_arg_implicit",
          DFSanLogArgImplicitFnTy, /* ShadowTy */ 11);

#undef getFn
  }
}

/// Computes the ID we will use for logging instructions for the passed Module.
///
/// Currently we assume a Module is an individual file, and we use a 32-bit
/// hash of that file's full path as the ID.
void DataFlowSanitizer::setUpModuleLogID(Module &M) {
  int NumUnits = std::distance(M.debug_compile_units_begin(),
                                M.debug_compile_units_end());
  SmallString<128> Path;
  if (!NumUnits) {
    LLVM_DEBUG(errs() << "No compile units found, probably not building "
                      << "with debug symbols\n");
    // Assume that the compiler is in the folder where the file is, and use
    // that folder to add more uniqueness to the ModuleID. Otherwise if we
    // just take the base name, we'll get the same ID for source files with
    // the same name.
    auto Err = sys::fs::current_path(Path);
    if (Err) {
      errs() << "Couldn't get current path to compute ModuleID: "
             << Err.value() << "\n";
      Path = "";
    }
    StringRef FileName = M.getName();
    sys::path::append(Path, FileName);
  } else {
    assert(NumUnits == 1 &&
           "We don't know how to generate IDs for more than one compile "
           "unit at a time");

    DICompileUnit *CUNode = *M.debug_compile_units_begin();
    const DIFile *File = CUNode->getFile();
    StringRef FileName = File->getFilename();
    StringRef Dir = File->getDirectory();
    sys::path::append(Path, Dir, FileName);
  }
  LLVM_DEBUG(errs() << "Got module path: " << Path << "\n");

  do {
    ModuleLogID = hash_combine(Path, llvm::sys::Process::GetRandomNumber());

    // Now see if the chosen module id will conflict with another file and
    // if it does choose a new one.
    SmallString<128> BytecodeFilename;
    sys::path::append(BytecodeFilename, ClOutputBytecodeLocation,
                      std::to_string(ModuleLogID));
    if (std::error_code EC =
            sys::fs::openFileForWrite(BytecodeFilename, BytecodeFD,
                                      sys::fs::CD_CreateNew)) {
      if (EC == errc::file_exists)
        continue;
      errs() << "Failed to create bytecode file out because of error "
             << EC.value() << "\n";
      errs() << "As this will be un-parse-able, aborting\n";
      std::exit(EXIT_FAILURE);
    }
    // No conflict! Keep the file open until we're ready to write to it
    // to avoid other instances from overwriting it.
    LLVM_DEBUG(errs() << "Writing module (name " << M.getName() << ") to "
                      << BytecodeFilename << "\n");
    break;

  } while (true);

  // Save it as metadata in the module for the parser
  NamedMDNode *TopNode = M.getOrInsertNamedMetadata("DFSanModuleID");
  MDNode *IDNode = MDNode::get(*Ctx,
                               MDString::get(*Ctx, std::to_string(ModuleLogID)));
  TopNode->addOperand(IDNode);
  LLVM_DEBUG(errs() << "Got Module Log ID '" << ModuleLogID << "'\n");
}

void DataFlowSanitizer::logGlobals(Module &M) {
  assert(LoggedGlobals.size() == 0 &&
         "Globals were assigned IDs outside of logGlobals. This should not "
         "happen. Aborting");

  LLVM_DEBUG(errs() << "Logging globals\n");
  std::vector<GlobalVariable *> GlobalsToLog;
  for (GlobalVariable &G : M.globals()) {
    if (G.isConstant()) continue;
    // Don't want to log the constructor array if one is present
    if (G.getName() == "llvm.global_ctors") continue;
    // Don't want to log the destructor array if one is present
    if (G.getName() == "llvm.global_dtors") continue;
    // Don't want to log gcov counter arrays.
    if (G.getName() == "__llvm_gcov_ctr") continue;
    // Don't want to log our own arrays
    if (G.getName().starts_with("__dfsan")) continue;

    Type *GlobalType = G.getValueType();
    if (!GlobalType->isSized())
      continue;
    if (GlobalType->isStructTy()) {
      // For structs we traverse them to figure out if they actually
      // have buffers in them.
      if (!typeHasArrays(GlobalType))
        continue;
    } else if (!GlobalType->isArrayTy())
      continue;

    // Check if the global belongs to special llvm sections that shouldn't
    // be instrumented. Copy/pasted from ASAN::ShouldInstrumentGlobal
    if (G.hasSection()) {
      StringRef Section = G.getSection();

      // Globals from llvm.metadata aren't emitted, do not instrument them.
      if (Section == "llvm.metadata") continue;

      // Do not instrument globals from special LLVM sections.
      if (Section.find("__llvm") != StringRef::npos ||
          Section.find("__LLVM") != StringRef::npos)
        continue;
    }

    GlobalsToLog.push_back(&G);
  }
  if (GlobalsToLog.empty()) {
    return;
  }

  // XXX: Create kVariable for __dfsan_log_global_buffers
  Function *Ctor = Function::Create(
    FunctionType::get(Type::getVoidTy(M.getContext()), false),
    GlobalValue::InternalLinkage, "__dfsan_log_global_buffers", &M);
  BasicBlock *CtorBB = BasicBlock::Create(M.getContext(), "", Ctor);
  IRBuilder<> IRB(ReturnInst::Create(M.getContext(), CtorBB));

  // Counter for Global ID
  uint64_t GlobalNum = 1;

  for (auto *GlobalToLog : GlobalsToLog) {
    LLVM_DEBUG(errs() << "Logging global " << *GlobalToLog << "\n");
    // I couldn't help myself :)
    assert(GlobalNum < (1LL << 28) && "Too many global buffers in file");

    uint64_t GlobalID = ID_GLOBAL | (uint64_t)(ModuleLogID) << 28 | GlobalNum;
    LoggedGlobals[GlobalToLog] = GlobalID;
    MDNode *IDNode =
        MDNode::get(*Ctx, MDString::get(*Ctx, std::to_string(GlobalID)));
    GlobalToLog->setMetadata("dfsan.id", IDNode);

    GlobalNum++;

    Value *ID = ConstantInt::get(Int64Type, GlobalID);
    Value *Addr = IRB.CreatePointerCast(GlobalToLog, IntptrTy);
    IRB.CreateCall(DFSanLogAllocFn, {ID, Addr});
  }
  appendToGlobalCtors(M, Ctor, 1);
}

/// Builds a wrapper function around the passed libfuzzer entry point function.
///
/// Apps wanting to use libfuzzer and oss-fuzz define a function called
/// LLVMFuzzerTestOneInput which receives a data pointer and the size of the
/// data. libfuzzer and dfsan provide an implementation of main (see
/// compiler-rt/lib/dfsan/DFSanMain.cpp) which reads in a passed input file
/// and pass the data to the entry point. This implementation of main is not
/// compiled with instrumentation (it's built and shipped alongside LLVM) so
/// our usual mechanism of introducing taint when the input file is read
/// doesn't work.
///
/// So instead what we do is as we're compiling the application code, we
/// create a new function which has the same name and signature as the entry
/// point function. This new function calls a dfsan runtime function
/// (dfsan_log_libfuzzer_entrypoint) which introduces taint, logs a message
/// for the dfsan parser, and then calls the original function.
void DataFlowSanitizer::buildLibfuzzerWrapper(Function *F) {
  FunctionType *FT = F->getFunctionType();
  StringRef Name = F->getName();
  F->setName("orig$" + Name);
  GlobalValue::LinkageTypes Linkage = F->hasLocalLinkage()
                                      ? F->getLinkage()
                                      : GlobalValue::LinkOnceODRLinkage;
  Function *NewF = Function::Create(FT, Linkage, F->getAddressSpace(),
                                    Name, F->getParent());

  BasicBlock *BB = BasicBlock::Create(*Ctx, "entry", NewF);
  // I couldn't figure out how to use NewF->args or NewF->arg_begin/arg_end
  // directly. Something something iterators are hard.
  // FWIW this is what I tried:
  // > std::vector<Value *> Args(NewF->arg_begin(), NewF->arg_end());
  // And the compiler got mad at me because I wasn't passing pointers:
  // > error: cannot convert 'llvm::Argument' to 'llvm::Value*' in
  //   initialization
  std::vector<Value *> Args;
  Function::arg_iterator AI = NewF->arg_begin();
  for (unsigned N = FT->getNumParams(); N != 0; ++AI, --N) {
    Args.push_back(&*AI);
  }

  CallInst::Create(DFSanLogLibfuzzerEntryPointFn, Args, "", BB);
  CallInst *CI = CallInst::Create(F, Args, "", BB);
  ReturnInst::Create(*Ctx, CI, BB);
}
