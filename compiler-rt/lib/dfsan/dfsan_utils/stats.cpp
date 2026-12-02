//===-- stats.cpp ----------------------------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
//===----------------------------------------------------------------------===//
#include "stats.h"
namespace dfsan_util {
#ifdef _DEBUG
std::map<std::string, int> Stats;

void incStatIf(bool Cond, const std::string &Name) {
  if(Cond) {
    Stats[Name]++;
  }
}

void incStat(const std::string &Name) {
  Stats[Name]++;
}
void printStats() {
  llvm::errs() << "======= RUN STATS =======\n";
  for (auto Entry : Stats) {
    llvm::errs() << Entry.first << " : " << Entry.second << "\n";
  }
}
#endif
}
