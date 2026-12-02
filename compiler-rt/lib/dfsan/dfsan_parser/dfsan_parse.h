//===-- dfsan_parse.h -----------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Main header for trace parser.
//
//===----------------------------------------------------------------------===//
#ifndef DFSAN_PARSE_H
#define DFSAN_PARSE_H

#include <map>
#include <vector>

#include "llvm/ADT/DenseMap.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/CommandLine.h"

#include "dfsan/dfsan_log.h"
#include "dfsan/dfsan_utils/require.h"
#include "dfsan_parse_logging.h"
#include "dfsan_parse_common.h"
#include "dfsan_parse_io.h"

namespace __dfsan {

enum class SinkType : unsigned {
  malloc,
  index,
  memtransfer,
  data,
  input,
  string,
  overRead,
};
}

// extern declaration of command line switches so we can use them in
// files other than the central one
extern llvm::cl::opt<std::string> InputFileName;
extern llvm::cl::opt<bool> UseMMap;
extern llvm::cl::opt<bool> Quiet;
extern llvm::cl::opt<bool> PrintStats;
extern llvm::cl::opt<bool> BranchExpr;
extern llvm::cl::opt<bool> ReturnExpr;
extern llvm::cl::opt<bool> PrettyPrint;
extern llvm::cl::opt<bool> DoLoops;
extern llvm::cl::opt<bool> VerboseLoopOutput;
extern llvm::cl::opt<std::string> BytecodeLocation;
extern llvm::cl::opt<bool> ServerMode;
extern llvm::cl::bits<__dfsan::SinkType> Sinks;
extern llvm::cl::opt<bool> Resilient;

namespace __dfsan {

inline bool wantMallocs() {
  return Sinks.isSet(SinkType::malloc);
}

inline bool wantIndices() {
  return Sinks.isSet(SinkType::index);
}

inline bool wantMemTransfers() {
  return Sinks.isSet(SinkType::memtransfer);
}

inline bool wantDataSinks() {
  return Sinks.isSet(SinkType::data);
}

inline bool wantInputSinks() {
  return Sinks.isSet(SinkType::input);
}

inline bool wantStringSinks() {
  return Sinks.isSet(SinkType::string);
}

inline bool wantOverReads() {
  return Sinks.isSet(SinkType::overRead);
}
// Struct to hold everything together. Each processing module
// defines its own struct that inherits from this one.
struct State {
  llvm::LLVMContext LLVMCtx;
  llvm::DenseMap<uint32_t, std::unique_ptr<llvm::Module>> Modules;
  llvm::DenseMap<uint64_t, llvm::Instruction *> Instructions;
  llvm::DenseMap<uint64_t, llvm::GlobalVariable *> Globals;

  uint32_t CurrentModuleID = 0;
  uint32_t CurrentThreadID = -1;

  State() {};
  virtual ~State() {};

  virtual const AnalysisInfo *getAnalysisInfo(const llvm::Function *F) = 0;
  virtual void output(std::string Fn) = 0;
  virtual void serve() {
    llvm::errs() << "I AM AN UNIMPLEMENTED SERVER!\n";
    return;
  }

  // If needed, sets the current loaded module to be NewModuleID and fires off
  // the notification that the current module has changed.
  void switchToModule(uint32_t NewModuleID) {
    if (CurrentModuleID == NewModuleID) {
      return;
    }
    VERBOSE_IR(llvm::errs() << "\tSending module change notification\n");

    CurrentModuleID = NewModuleID;
    moduleChanged();
  }

  // Subclasses can override this to take action when the current active
  // module changes.
  virtual void moduleChanged() {};

  void switchToThread(uint32_t NewThreadID) {
    if (CurrentThreadID == NewThreadID) {
      return;
    }

    VERBOSE(llvm::errs() << llvm::formatv("\tSwitching threads: {0} -> {1}\n",
                                         CurrentThreadID, NewThreadID));

    CurrentThreadID = NewThreadID;
    threadChanged();
  }

  // Subclasses can override this to take action when the current active
  // thread changes.
  virtual void threadChanged() {};
};

} // namespace __dfsan

// These need the definition of struct State
#include "dfsan_parse_sym.h"

namespace __dfsan {

extern const MsgFuncs SymFuncs[NUM_MESSAGE_TYPES];

} // namespace __dfsan

#endif // DFSAN_PARSE_H
