//===-- stats.h ------------------------------------------------------------==//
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
#ifndef DFSAN_STATS_H
#define DFSAN_STATS_H
#include <map>
#include "llvm/Support/raw_ostream.h"
#include "llvm/Support/Format.h"
namespace dfsan_util {
#ifdef _DEBUG
  extern std::map<std::string, int> Stats;
  void incStatIf(bool Cond, const std::string &Name);
  void incStat(const std::string &Name);
  void printStats();
#else
  inline void incStatIf(bool Cond, const std::string &Name) {}
  inline void incStat(const std::string &Name) {}
  inline void printStats() {}
#endif

}
#endif // DFSAN_STATS_H
