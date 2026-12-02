//===-- dfsan_parse_symstate.h ------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// State management definitions for the symbolic execution parser.
// Contains SymState class, frame management structures (FrameInfo,
// LoopFrameInfo, StackFrameInfo), ModuleInfo, and InstToExpr visitor.
//===----------------------------------------------------------------------===//

#ifndef DFSAN_PARSE_SYMSTATE_H
#define DFSAN_PARSE_SYMSTATE_H

#include <string>

#include "loop_handler_sym.h"
#include "dfsan/dfsan_utils/json.hpp"
#include "dfsan/dfsan_utils/ir_to_z3.h"

namespace __dfsan {

// Forward declarations
struct SymState;
struct StringInfo;

bool isThreadEntryFrame(llvm::Function *F);

class InstToExpr : public dfsan_util::IrToZ3 {
public:
  ExprType CurrentType;
  SymState *State;
  llvm::Value *TopLevelRequest = nullptr;
  InstToExpr(z3::context &Ctx) : dfsan_util::IrToZ3(Ctx) {}
  std::optional<z3::expr> lookupExprFor(llvm::Value *V) override;
  std::optional<z3::expr> lookupFallbackExprFor(llvm::Value *V) override;
  std::optional<z3::expr> lookupMemoryAt(llvm::LoadInst &LI,
                                          uint64_t Addr) override;
};

typedef std::map<ExprType, Op *> OpsByType;

typedef llvm::DenseMap<const llvm::Loop *, std::optional<ScevExpr>> LoopMapType;
typedef llvm::ValueMap<llvm::Value *, OpsByType> OpsMapType;
typedef llvm::ValueMap<llvm::Value *, std::optional<z3::expr>> DepsMapType;

struct FrameInfo {
public:
  enum FrameKind {
    Frame_Stack,
    Frame_Loop,
  };

  // Initialized to 0 in `dfsan_parse_symstate.cpp` because C++ doesn't like
  // static member variables being initialized here.
  static uint64_t CurrFrameID;

  uint64_t FrameID;

  // The primary mapping from Values to Ops
  OpsMapType OpsMap;

  // The backup map. We store actual runtime values of things that we may not be
  // able to calculate expressions for here. If we fail to calculate the
  // expression for something, we just use its runtime DepsMap value in
  // expressions that rely on it
  // Note that the order of checking is always:
  // 1) Is it in the Ops map?
  // 2) Can I get it from the IR?
  // 3) Is it in the Deps map?
  DepsMapType DepsMap;

  // Keep track of allocs associated with this frame. When the frame goes out of
  // scope, the allocs do too
  // (actually enforced in SymState::pushFrame/popFrame)
  std::vector<std::unique_ptr<BufferOp>> AssociatedAllocs;
  // Keep track of the loop iteration expressions associated with each loop
  // If a loop is deemed to be unanalyzable, its scevExpr is None
  LoopMapType Loops;

  // Set of instructions which have loop entries
  llvm::SmallPtrSet<const llvm::Instruction *, 4> InstrsWithLoopOps;

  FrameInfo(FrameKind Kind) : Kind(Kind) {
    FrameID = ++CurrFrameID;
  }

private:
  const FrameKind Kind;

public:
  FrameKind getKind() const { return Kind; }

  static bool classof(const FrameInfo *F) {
    return true;
  }
};

typedef std::shared_ptr<FrameInfo> FrameInfoPtr;

struct LoopFrameInfo;
struct StackFrameInfo;

// These need to be shared_ptrs because, in server mode they are owned by
// AllFrames, while in normal mode, they're owned by the Frame tree and go out
// of scope when their owning frame goes out of scope
typedef std::shared_ptr<LoopFrameInfo> LoopFrameInfoPtr;
typedef std::shared_ptr<StackFrameInfo> StackFrameInfoPtr;


// for how loop frames are used
struct LoopFrameInfo : public FrameInfo {
  // The Loop that this is a frame for. This frame represents one iteration of
  // Loop
  llvm::Loop *Loop;
  // The ID of the frame corresponding to the scope containing Loop. Either
  // another Loop Frame (if this is a nested loop) or a stack frame (if this is
  // a top-level loop) Used by server mode to reconstruct loop hierarchies
  uint64_t ParentID;
  // The previous iteration of this loop, if there was one. Used by phi nodes to
  // check previous iterations. In server mode, these are kept indefinitely, as
  // we may need to restore state from any loop iteration. In normal mode, only
  // the last iteration is kept
  LoopFrameInfoPtr LastIteration;

  LoopFrameInfo(llvm::Loop *Loop, uint64_t ParentID)
      : FrameInfo(Frame_Loop), Loop(Loop), ParentID(ParentID) {
    LastIteration = nullptr;
  }

  static bool classof(const FrameInfo *F) {
    return F->getKind() == Frame_Loop;
  }
};

// Keeps track of individual function frames.
// When we call a new function, create a new StackFrameInfo and add it to our
// FrameInfo stack. When we return from a function, remove the current
// FrameInfo. RET messages look at the last returned FrameInfo and ARG messages
// look at the previously called function's FrameInfo, and everything else can
// only look at its current function's FrameInfo
struct StackFrameInfo : public FrameInfo {
  // The current iteration of each loop we are in, from outermost to
  // innermost
  llvm::SmallVector<LoopFrameInfoPtr, 2> LoopFrames;
  llvm::Function *Function;
  // Constant-continuation hint (see constStringContinuation): per compare
  // branch id, the concrete bytes its untainted operand took in this frame,
  // in order.  Their count is the index into the constant string.
  std::map<uint64_t, std::vector<uint64_t>> CmpConstSeq;

  StackFrameInfo(llvm::Function *F)
      : FrameInfo(Frame_Stack), Function(F) {}

  static bool classof(const FrameInfo *F) {
    return F->getKind() == Frame_Stack;
  }
};

struct ModuleInfo {
  // Keeps track of globals in this module and their expressions.
  // The instruction visitor can look here if it ends up visiting a
  // GlobalVariable.
  llvm::DenseMap<llvm::GlobalVariable *, z3::expr> Globals;
  // Keeps track of the analysis information for each function
  llvm::DenseMap<const llvm::Function *, std::unique_ptr<AnalysisInfo>>
      AnalysisInfos;
};

typedef std::vector<std::pair<ParserRange, const BufferOp *>>
    BufferMemoryMap;
typedef std::pair<uint64_t, uint64_t> IDToFrame;
typedef std::pair<uint64_t, FrameInfoPtr> FrameMapEntry;
typedef std::vector<StackFrameInfoPtr> FrameStack;

// Our own State struct. Assumes we're included after State has been defined.
// Without exceptions a Z3 error would pass silently, leaving a null term.
static void z3ErrorFatal(Z3_context C, Z3_error_code E) {
  llvm::errs() << "FATAL: Z3 error at message " << ::MessageCount << ": "
               << Z3_get_error_msg(C, E) << "\n";
  exit(EXIT_FAILURE);
}

struct SymState : State {
  private:
    // Stores the current set of active frames per thread
    llvm::DenseMap<u32, FrameStack> FrameStacks;
    // Returns the current set of active frames for the current thread
    FrameStack& currentFrameStack() {
      return FrameStacks[CurrentThreadID];
    }

    // Stores the previously returned frame per thread
    std::map<u32, StackFrameInfoPtr> LastReturnedFrameInfos;

    // Stores the previously returned frames at point of setjmp for each jmpenv
    // Longjmp calls will use this to restore frame context
    // Note: We do not need an equivalent for LastReturnedFrameInfos. The
    // LastReturnedFrameInfo is set during the parsing of FN_END to preserve
    // that function frame's Ops map and is fetched immediately after during
    // parsing of RETURN to forward any Ops map entries for the returned value,
    // after which, it can be discarded. This operation is atomic, so a longjmp
    // could never interrupt the set/get of LastReturnedFrameInfo.
    llvm::DenseMap<u32, llvm::DenseMap<uint64_t, StackFrameInfoPtr>>
      SetJmpFrameInfos;

  public:
    z3::context Ctx;
    InstToExpr ExprWalker;
    ScevToExpr ScevWalker;

    TaintedMemoryMap Memory;
    std::vector<Sink *> Sinks;

    llvm::DenseMap<uint32_t, std::unique_ptr<ModuleInfo>> ModuleInfos;
    // Track lifetime for global buffers
    llvm::SmallVector<std::unique_ptr<BufferOp>, 0> GlobalBuffers;
    // Temp storage for branches for the next malloc we find. Since branches
    // come before the malloc, we need a place to store them before associating
    // them with the Malloc itself
    std::vector<BranchOp *> CurrBranches;

    std::vector<Op *> Ops;

    // -dfsan-store-implicit: ite expressions built by STORE_IMPLICIT, keyed
    // by store id, consumed by the STORE message that follows.
    std::map<uint64_t, Op *> PendingImplicitStores;

    // -dfsan-arg-implicit: ite expressions built by ARG_IMPLICIT, keyed by
    // (call id, argument number), consumed by the callee's ARGUMENT message
    // whose runtime_id is the call id.  The call is kept to check that the
    // consuming argument belongs to its callee.
    std::map<std::pair<uint64_t, unsigned>, std::pair<Op *, llvm::CallBase *>>
        PendingImplicitArgs;

    // JSON records of tainted return values, emitted under "returns".
    std::vector<nlohmann::json> Returns;

    // Keeps track of memory that's been allocated by tainted mallocs
    BufferMemoryMap MallocMemory;

    SymLoopHandler LoopHandler;

    // Stores all the frames that we've built over the course of the program.
    // We store them as a "map" (sorted vector really) where the key is the
    // FrameID, and the value a Pointer to the FrameInfo object.
    // Only used in server mode.
    std::vector<FrameMapEntry> AllFrames;
    // Maps instruction and argument IDs to the FrameIDs where we saw them.
    // Sorted by the first element in the pair.
    // Only used in server mode.
    std::vector<IDToFrame> IDsToFrames;

    // Allows easy iteration over the Expr Types
    // Unless we are doing overreads, we only want base expressions. If we want
    // overreads, we want memtransfers as well
    llvm::SmallVector<ExprType, 2> ExprTypes;

    // Metadata for IndexOfs
    // See the definition of IndexOfInfo for more information
    std::map<std::string, IndexOfInfo> IndexOfInfos;

    // Metadata for String Expressions
    // See the definition of StringInfo for more information
    std::map<std::string, StringInfo> StringInfos;

    // Per-stream file_size symbolic variables.
    // Key: stream_id (FILE* cast to u64). Created lazily on first use.
    llvm::DenseMap<uint64_t, z3::expr> FileSizeVars;

    // Symbolic sizes of files written with tainted byte counts, keyed by
    // (dev, ino).  Starts at the concrete size before the first modelled
    // write; each FILE_WRITE sets size = max(size, off + count), with count
    // symbolic when its label is set.  STAT_SIZE of such a file reads it.
    std::map<std::pair<uint64_t, uint64_t>, z3::expr> FileSizeModels;

    // Byte expressions spooled to files, keyed by (dev, ino) then file
    // offset: FILE_DATA_WRITE stores them, FILE_DATA_READ restores them to
    // the destination memory (read/pread/mmap round trip).
    std::map<std::pair<uint64_t, uint64_t>, std::map<uint64_t, MemWrites>> FileData;

    // Diagnostic counters for performance analysis.
    uint64_t NumBranchesProcessed = 0;
    uint64_t NumBranchExprsBuilt = 0;
    uint64_t NumCopyMemoryBytes = 0;

    // Returns (creating if necessary) the file_size Z3 bitvector for a stream.
    z3::expr getOrCreateFileSize(uint64_t stream_id);

    SymState() : ExprWalker(Ctx) {
      Z3_set_error_handler(Ctx, z3ErrorFatal);
      ExprWalker.State = this;
      LoopHandler.State = this;
      // Get SMT2 strings whenever we do expr.to_string
      Z3_set_ast_print_mode(Ctx, Z3_PRINT_SMTLIB2_COMPLIANT);
      ScevWalker.State = this;
      ExprTypes.push_back(ExprType::base);
      if (wantOverReads()) {
        ExprTypes.push_back(ExprType::memtransfer);
      }
    }

    virtual ~SymState();

    void output(std::string Fn) override;
    void serve() override;

    void addMappedMemory(const BufferOp *Malloc);
    void removeMappedMemory(u64 BaseAddress);
    const BufferOp *findBuffer(u64 Address) const;
    std::optional<z3::expr> getExprFor(llvm::Value *V, ExprType Type,
                                       bool FailOK = false);
    bool wasMemtransferTainted(llvm::Value *V);
    z3::expr getSymbolicOrConcreteBaseExprFor(llvm::Value *V,
                                              dfsan_label Label,
                                              u64 ConcreteValue,
                                              unsigned ConcreteValueSize,
                                              const llvm::StringRef StrForMsgs);
    std::optional<ScevExpr> getExprForScev(const llvm::SCEV *S) {
      return ScevWalker.visit(S);
    }

    // Server Functions
    nlohmann::json serveGetFrames(const nlohmann::json &Cmd);
    bool serveSetUpFrame(uint64_t FrameID);
    nlohmann::json serveLookupExpr(const nlohmann::json &Cmd);
    nlohmann::json serveLookupFallbackExpr(const nlohmann::json &Cmd);
    void dumpFrames(bool verbose = false);
    void peekFrames();
    // Classifies leftover function frames at program end. Daemon-style
    // traces (servers killed mid-loop) naturally leave every thread's entry
    // function on the stack; only escalate to a WARNING when a leftover
    // bottom frame isn't a thread-entry.
    void reportLeftoverFrames();

    // Heuristic: top-of-stack for a thread whose only frame is a thread-entry
    // trampoline (main, std::thread::_State_impl, pthread start routines…).
    // Used to relax assertions that expect a caller frame to exist — thread
    // entries are set up in the spawning thread, so there's nothing to pop to.
    // True when there's no caller frame to pop to on this thread. Either the
    // stack is empty (a freshly-seen thread that hasn't hit its first
    // FN_START), or only the bottom frame exists — which for a worker thread
    // is the spawning thread's responsibility, not ours. Callers that would
    // pop to find a caller frame should degrade instead of asserting.
    bool atThreadEntry() { return numFrames() <= 1; }

    // Further classifier: does the single bottom frame *look* like a thread
    // entry trampoline (main, std::thread::_State_impl, pthread routines…).
    // Used to keep end-of-trace diagnostics calibrated.
    bool bottomLooksLikeThreadEntry() {
      return numFrames() == 1 && isThreadEntryFrame(getStackFrame()->Function);
    }

    llvm::Loop *getLoopFor(const llvm::Value *V);
    // Get the frame which has information for a given value
    FrameInfo *getFrameFor(const llvm::Value *V);
    LoopFrameInfo *getFrameForLoop(const llvm::Loop *L, const llvm::Value *OriginV = nullptr);
    StringExpr *getStringExpr(uint64_t ID, uint64_t Addr, uint64_t Len);

    void addToOpsMap(llvm::Value *V, Op *TheOp, ExprType Type) {
      release_assert(TheOp, "Trying to add nullptr to the opsMap");
      VERBOSE_IR(llvm::errs() << "\tAdding " << *V << " to ops map\n");
      FrameInfo *Frame = getFrameFor(V);
      Frame->OpsMap[V][Type] = TheOp;
    }

    void addToDepsMap(llvm::Value *V, z3::expr Expr) {
      FrameInfo *Frame = getFrameFor(V);
      Frame->DepsMap[V] = Expr;
    }

    Op *getFromOpsMap(llvm::Value *V, ExprType Type) {
      FrameInfo *Frame = getFrameFor(V);
      if (Frame->OpsMap.count(V) && Frame->OpsMap[V].count(Type)) {
        Op *TheOp = Frame->OpsMap[V][Type];
        release_assert(TheOp,
                       "Somehow we're getting nullptrs in the ops map\n");
        return TheOp;
      }

      return nullptr;
    }

    std::optional<z3::expr> getFromDepsMap(llvm::Value *V) {
      FrameInfo *Frame = getFrameFor(V);
      if (Frame->DepsMap.count(V)) {
        return Frame->DepsMap[V];
      }

      return std::nullopt;
    }

    StackFrameInfo *getStackFrame() {
      release_assert(currentFrameStack().size() > 0,
                     "Trying to get frame when there is none");
      return currentFrameStack().back().get();
    }

    StackFrameInfoPtr getLastReturnedFrameInfo() {
      release_assert(LastReturnedFrameInfos.count(CurrentThreadID),
                     "Trying to access a previous frame for thread "
                     << CurrentThreadID << "which isn't there");
      return LastReturnedFrameInfos.at(CurrentThreadID);
    }

    void setLastReturnedFrameInfo(StackFrameInfoPtr &&NewFrame) {
      release_assert(NewFrame, "Trying to add null frame as LastReturned");
      LastReturnedFrameInfos[CurrentThreadID] = NewFrame;
    }

#define HANDLE_NEW_FRAME(NewFrame)                                  \
  if (!ServerMode) {                                                \
    return NewFrame;                                                \
  }                                                                 \
                                                                    \
  AllFrames.push_back(std::make_pair(NewFrame->FrameID, NewFrame)); \
  return NewFrame;

    LoopFrameInfoPtr getNewLoopFrame(llvm::Loop *L, uint64_t ParentID) {
      auto NewFrame = std::make_shared<LoopFrameInfo>(L, ParentID);
      HANDLE_NEW_FRAME(NewFrame);
    }

    StackFrameInfoPtr getNewStackFrame(llvm::Function *F) {
      auto NewFrame = std::make_shared<StackFrameInfo>(F);
      HANDLE_NEW_FRAME(NewFrame);
    }
#undef HANDLE_NEW_FRAME

    StackFrameInfoPtr popFrame() {
      release_assert(currentFrameStack().size() > 0,
                     "Trying to pop from empty frame stack");
      StackFrameInfoPtr Ret = std::move(currentFrameStack().back());
      currentFrameStack().pop_back();

      // Remove all the frame's allocs from mapped memory
      for (auto const &Op : Ret->AssociatedAllocs) {
        removeMappedMemory(Op->Address);
      }

      return Ret;
    }

    void pushFrame(StackFrameInfoPtr Frame) {
      VERBOSE_LOOPS(llvm::errs() << "Adding stack frame \n");
      VERBOSE_LOOPS(dump(*Frame, llvm::errs(), 2, false));
      // Add the frame's allocs to mapped memory
      for (auto const &Op : Frame->AssociatedAllocs) {
        addMappedMemory(Op.get());
      }

      currentFrameStack().push_back(std::move(Frame));
    }

    void saveSetJmpFrame(uint64_t jmpenv) {
      SetJmpFrameInfos[CurrentThreadID][jmpenv] = currentFrameStack().back();
    }

    // True if Frame is a frame in which a setjmp was recorded for the
    // current thread (any jmp_buf address).
    bool isSetJmpFrame(const StackFrameInfoPtr &Frame) {
      auto It = SetJmpFrameInfos.find(CurrentThreadID);
      if (It == SetJmpFrameInfos.end())
        return false;
      for (auto const &KV : It->second) {
        if (KV.second == Frame)
          return true;
      }
      return false;
    }

    void restoreSetJmpFrame(uint64_t jmpenv) {
      FrameStack &Stack = currentFrameStack();
      StackFrameInfoPtr targetFrame;
      auto ThreadIt = SetJmpFrameInfos.find(CurrentThreadID);
      if (ThreadIt != SetJmpFrameInfos.end()) {
        auto EnvIt = ThreadIt->second.find(jmpenv);
        if (EnvIt != ThreadIt->second.end())
          targetFrame = EnvIt->second;
      }

      // The target frame must still be on the stack, otherwise the loop
      // below would pop every frame and crash on back() of an empty vector.
      // The jmp_buf passed to longjmp need not be the one passed to setjmp:
      // programs copy jmp_bufs (libzahl's zsetup() does
      // `*libzahl_jmp_buf = *env` and longjmps on the global copy), so the
      // address recorded at SETJMP never matches the LONGJMP one.  A jmp_buf
      // can also go stale when its setjmp frame already returned.  In those
      // cases fall back to the innermost frame on the stack in which a
      // setjmp was recorded: a longjmp always lands in a frame that called
      // setjmp, and the innermost such frame is the most likely target.
      bool onStack = false;
      if (targetFrame) {
        for (auto const &F : Stack) {
          if (F == targetFrame) {
            onStack = true;
            break;
          }
        }
      }
      if (!onStack) {
        targetFrame = nullptr;
        for (auto It = Stack.rbegin(); It != Stack.rend(); ++It) {
          if (isSetJmpFrame(*It)) {
            targetFrame = *It;
            break;
          }
        }
        if (!targetFrame) {
          llvm::errs() << "WARNING: longjmp to jmp_buf " << jmpenv
                       << " with no matching setjmp frame on the stack; "
                       << "leaving the frame stack untouched\n";
          return;
        }
        llvm::errs() << "WARNING: longjmp to jmp_buf " << jmpenv
                     << " does not match a recorded setjmp; unwinding to "
                     << "the innermost setjmp frame ("
                     << targetFrame->Function->getName() << ")\n";
      }

      // Pop frames until we reach the target frame
      // Note: This is not technically representative of how setjmp/longjmp
      // actually behaves. An equivalent would be us rolling back to a partial
      // frame, but that is difficult to reason about. It should be unlikely
      // that we run into related issues since accessing a variable that's been
      // reset is UB.
      while (Stack.back() != targetFrame) {
        popFrame();
      }
    }

    void addScopedAlloc(std::unique_ptr<BufferOp> Op) {
      addMappedMemory(Op.get());
      currentFrameStack().back()->AssociatedAllocs.push_back(std::move(Op));
    }

    size_t numFrames() {
      return currentFrameStack().size();
    }

    // Adds the memory for a module-global buffer to our mapped memory.
    // It also saves the BufferOp to the GlobalBuffers list so the Op's lifetime
    // lasts for the length of the parsing session
    void addModuleAlloc(std::unique_ptr<BufferOp> Op) {
      addMappedMemory(Op.get());
      GlobalBuffers.push_back(std::move(Op));
    }

    void moduleChanged() override {
      if (!ModuleInfos.count(CurrentModuleID)) {
        ModuleInfos[CurrentModuleID] = std::make_unique<ModuleInfo>();
      }

      ExprWalker.DL = &Modules[CurrentModuleID]->getDataLayout();
    }

    // If F exists, LoadModuleInfo must have already been called
    AnalysisInfo *getAnalysisInfo(const llvm::Function *F) override {
      assert(F->getParent() == Modules[CurrentModuleID].get()
             && "Loading a function when module isn't current" );

      ModuleInfo *CurrentModuleInfo = ModuleInfos[CurrentModuleID].get();

      if (!CurrentModuleInfo->AnalysisInfos.count(F)) {
        VERBOSE_STRV("\tLoading scev info for function {0}\n",
                     F->getName());
        CurrentModuleInfo->AnalysisInfos[F] =
            std::make_unique<AnalysisInfo>(*F);
      }

      return CurrentModuleInfo->AnalysisInfos[F].get();
    }

    void addGlobalExpr(llvm::GlobalVariable *G, z3::expr &Expr) {
      assert(ModuleInfos.count(CurrentModuleID) &&
             "Don't have a ModuleInfo struct for the current module");
      auto &GlobalsMap = ModuleInfos[CurrentModuleID]->Globals;

      // Can't just use [] because z3 expressions don't have a default
      // constructor, and need to do the find-assign-replace dance because
      // try_emplace won't replace an existing value.
      auto V = GlobalsMap.find(G);
      if (V == GlobalsMap.end()) {
        GlobalsMap.try_emplace(G, Expr);
      } else {
        V->second = Expr;
      }
    }

    // Returns the ALLOC-backed expression for G, or std::nullopt if the
    // DFSan instrumentation pass's logGlobals() skipped G (no ALLOC record
    // was emitted). logGlobals() only emits ALLOC records for globals whose
    // layout contains an ArrayType; struct-of-pointer shapes — e.g.
    // std::unique_ptr<T> (`{ { { ptr } } }`), plain holder structs
    // (`{ ptr }`), and anything else with no array nested inside — are
    // silently skipped. Callers (see InstToExpr::lookupExprFor) treat the
    // nullopt case as "opaque base address" and fall through to the
    // generic GlobalValue bv_const handling, producing a fresh
    // `GVVar_<name>` symbol. That is sound for Z3 reasoning because only
    // the address of the storage is needed through this path; its
    // contents are never consulted via the missing-ALLOC fallback.
    std::optional<z3::expr>
    getGlobalExpr(llvm::GlobalVariable *G) {
      assert(ModuleInfos.count(CurrentModuleID) &&
             "Don't have a ModuleInfo struct for the current module");
      auto Entry = ModuleInfos[CurrentModuleID]->Globals.find(G);
      if (Entry == ModuleInfos[CurrentModuleID]->Globals.end()) {
        return std::nullopt;
      }
      return Entry->second;
    }

    // Associates the passed instruction/argument ID with the currently active
    // frame
    // Only for server mode
    void addToFrameMap(uint64_t ID) {
      if (!ServerMode)
        return;

      VERBOSE_STRV("Adding {0} to frame map\n", ID);
      llvm::Value *V = getValueFromID(*this, ID);
      IDsToFrames.push_back(std::make_pair(ID, getFrameFor(V)->FrameID));
    }

    void serveReset() {
      // Clear the Stack Frame so we can bring in frames on-demand as requested
      // by the queries.
      currentFrameStack().clear();
      // Set the current module ID to none so we can do module switching properly
      CurrentModuleID = 0;
    }

    void threadChanged() override {
      if (!FrameStacks.count(CurrentThreadID)) {
        FrameStacks[CurrentThreadID] = FrameStack();
      }
    }

    bool getExprForCanFail() {
      // If we only have one expression type active it's not okay to fail to
      // find the Op in a call to getOpFor. If we have more than one active then
      // it would be possible that we don't find the Op for a particular taint
      // type.
      //
      // Use this when you're looping through all expression/taint types to try
      // to find the Op you're interested in.
      return ExprTypes.size() > 1;
    }
};

} // namespace __dfsan

#endif // DFSAN_PARSE_SYMSTATE_H
