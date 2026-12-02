//===-- dfsan_parse_logging.h ---------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Defines DEBUG & co logging macros
//
//===----------------------------------------------------------------------===//
#ifndef DFSAN_PARSE_LOGGING_H
#define DFSAN_PARSE_LOGGING_H

#include <regex>

#include "llvm/Support/Debug.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/FormatVariadic.h"

// Suppress release build warnings about unused variables
#define _unused(x) ((void)(x))

extern int MessageCount;

// Like assert but it works in release mode. Use wisely
#define release_assert(stmt, msg)                                              \
  if (__builtin_expect(!(stmt), 1)) {                                          \
    llvm::errs() << "FATAL: " << __FILE__ << ":" << __LINE__                   \
                 << ": Message " << MessageCount << ": " << msg;            \
    exit(EXIT_FAILURE);                                                        \
  }

#define DEBUG_TYPE "DFSAN_PARSE"

#define DUMP_VAR(var) llvm::errs() << #var << ": " << var << "\n";
#define LOOP_NAME(L) do { L->getHeader()->printAsOperand(llvm::errs()); llvm::errs() << "\n"; } while(0)

#define DEBUG_STR(fmt, ...) LLVM_DEBUG(llvm::errs() << llvm::format(fmt, __VA_ARGS__))
#define VERBOSE(x) DEBUG_WITH_TYPE("DFSAN_PARSE_VERBOSE", x)
#define VERBOSE_STR(fmt, ...) VERBOSE(llvm::errs() << llvm::format(fmt, __VA_ARGS__))
// These use formatv instead of format
#define DEBUG_STRV(fmt, ...) LLVM_DEBUG(llvm::errs() << llvm::formatv(fmt, __VA_ARGS__))
#define VERBOSE_STRV(fmt, ...) VERBOSE(llvm::errs() << llvm::formatv(fmt, __VA_ARGS__))

// For known errors
#define DEBUG_FIXME(x) DEBUG_WITH_TYPE("DFSAN_FIXME", x)

#define LOG(x) do { if (!Quiet) x; } while(0)
#define WARN(x) do { if (!Quiet) x; } while(0)

#define VERBOSE_Z3(x) DEBUG_WITH_TYPE("DFSAN_PARSE_VERBOSE_Z3", x)
#define VERBOSE_IR(x) DEBUG_WITH_TYPE("DFSAN_PARSE_VERBOSE_IR", x)
#define VERBOSE_LOOPS(x) DEBUG_WITH_TYPE("DFSAN_PARSE_LOOPS", x)

// Work around z3's indentation mania so that our debug statements look
// 'pretty'
#define EXPR_TO_STR(Expr, prefix) regex_replace(Expr.to_string(), std::regex("\n"), prefix).c_str()

#ifndef NDEBUG
extern llvm::cl::opt<int> DebugAfter;
extern llvm::cl::opt<int> DebugBefore;

inline void startDebugging() {
  const char *OurDebugTypes[7] = {"DFSAN_PARSE",
                                  "DFSAN_FIXME",
                                  "DFSAN_PARSE_VERBOSE",
                                  "DFSAN_PARSE_VERBOSE_Z3",
                                  "DFSAN_PARSE_VERBOSE_IR",
                                  "IR_TO_Z3_VERBOSE",
                                  "DFSAN_PARSE_LOOPS"};

    llvm::DebugFlag = true;
    llvm::setCurrentDebugTypes(OurDebugTypes, 7);
}

inline void stopDebugging() {
  llvm::DebugFlag = false;
}

inline void shouldStartDebugging(int MsgCount) {
  // This will only work if you haven't enabled *any* debugging
  if (MsgCount > DebugAfter && MsgCount <= DebugBefore && !llvm::DebugFlag) {
    llvm::errs() << llvm::format("Turning on debugging at message %lu\n", MsgCount);
    startDebugging();
  }
}

inline void shouldStopDebugging(int MsgCount) {
  if (MsgCount > DebugBefore && llvm::DebugFlag) {
    llvm::errs() << llvm::format("Turning off debugging at message %lu\n", MsgCount);
    stopDebugging();
  }
}

inline void initializeDebugging() {
  if (DebugAfter.getNumOccurrences() > 0 && DebugBefore.getNumOccurrences() > 0 &&
      DebugAfter >= DebugBefore) {
    llvm::errs() << llvm::format("error: --debug-after (%d) must be less than "
                                 "--debug-before (%d)\n", (int)DebugAfter, (int)DebugBefore);
    exit(EXIT_FAILURE);
  }
  // If DebugBefore is set but DebugAfter is not, enable debugging from the start
  if (DebugBefore < (int)((1U << 31) - 1) && DebugAfter == (int)((1U << 31) - 1)) {
    llvm::errs() << "Turning on debugging at message 0\n";
    startDebugging();
  }
}
#else
#define shouldStartDebugging(x)
#define shouldStopDebugging(x)
#define initializeDebugging()
#endif


namespace __dfsan {
struct FrameInfo;
class Op;
std::string toString(const Op *TheOp, bool verbose, std::string prefix);
void dump(const FrameInfo &Frame, llvm::raw_ostream &OS, unsigned Depth, bool verbose);
} // namespace __dfsan

#endif // DFSAN_PARSE_LOGGING_H
