//===-- mergeable_range.cpp ------------------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Implements a MergeableRange struct representing ranges of integers which
// can be operated on.
//
//===----------------------------------------------------------------------===//
#include "llvm/Support/Debug.h"
#include "llvm/Support/raw_ostream.h"

#include "mergeable_range.h"

#define DEBUG_TYPE "MERGEABLE_RANGE"
#define DEBUG_STRV(fmt, ...) LLVM_DEBUG(errs() << formatv(fmt, __VA_ARGS__))
#define DEBUG_RAW(raw_string) LLVM_DEBUG(errs() << raw_string)

using namespace dfsan_util::ranges;
using namespace llvm;

namespace dfsan_util {
namespace ranges {

// Tries to append the NewRange into the vector (assumes the vector is sorted).
// If there's a range that's the same or encompasses the new range
// nothing happens.
// if the range can be merged into the last range in the vector, then
// that one is modified instead.
static void appendRange(RangeList &Sources,
                        const MergeableRange &NewRange) {
  if (!Sources.size()) {
    Sources.push_back(NewRange);
    DEBUG_STRV("\tEmpty sources, added it: {0}\n", Sources);
    return;
  }

  DEBUG_STRV("\tTrying to add range {0}, have {1} already\n", NewRange,
               Sources.size());

  // See if we can merge or subsume with the last range in the vector.
  MergeableRange &Before = Sources.back();
  DEBUG_STRV("\t\tChecking if we can merge with last range: {0}\n", Before);
  if (Before.merge(NewRange, MergeableRange::After)) {
    DEBUG_STRV("\t\tMerged {0}\n", Before);
    return;
  }

  DEBUG_RAW("\t\tAppending new non-overlaping range\n");
  Sources.push_back(NewRange);
}

RangeList getUnion(const RangeList &One, const RangeList &Two) {
  // Merge the ranges. We do a 'sorted-list-merge' kind of operation, adding
  // the smallest range of the two lists at a time.
  if (One.size() == 0) {
    return Two;
  }

  if (Two.size() == 0) {
    return One;
  }

  size_t Idx1 = 0;
  size_t Idx2 = 0;
  RangeList Dest;

  do {
    DEBUG_STRV("\tChoosing between Op1 {0} and Op2 {1}\n", One[Idx1],
                 Two[Idx2]);
    if (One[Idx1] == Two[Idx2]) {
      appendRange(Dest, One[Idx1]);
      ++Idx1;
      ++Idx2;
    } else if (One[Idx1] < Two[Idx2]) {
      appendRange(Dest, One[Idx1]);
      ++Idx1;
    } else {
      appendRange(Dest, Two[Idx2]);
      ++Idx2;
    }
    if (Idx1 == One.size()) {
      DEBUG_STRV(
          "\tRan out of Op1 sources, adding the rest of Op2 from "
          "Index: {0} Size: {1}\n", Idx2, Two.size());
      while (Idx2 < Two.size()) {
        appendRange(Dest, Two[Idx2]);
        ++Idx2;
      }
      return Dest;
    } else if (Idx2 == Two.size()) {
      DEBUG_STRV(
          "\tRan out of Op2 sources, adding the rest of Op1 from "
          "Index: {0} Size: {1}\n", Idx1, One.size());
      while (Idx1 < One.size()) {
        appendRange(Dest, One[Idx1]);
        ++Idx1;
      }
      return Dest;
    }
  } while (true);
}

// Tries to add the NewRange into the vector. If there's a range that's
// the same or encompasses the new range nothing happens.
void addRange(RangeList &Sources, const MergeableRange &NewRange) {
    if (!Sources.size()) {
    Sources.push_back(NewRange);
    return;
  }

  DEBUG_STRV("\tTrying to add range {0}, have {1} already\n",
               NewRange, Sources.size());

  // Get the first Range with a Start larger than NewRange's (ie. the range
  // that would go after NewRange)
  auto Where = std::lower_bound(Sources.begin(), Sources.end(), NewRange);

  // See if we can merge with the range that's after the new one
  if (Where != Sources.end()) {
    MergeableRange &After = *Where;
    DEBUG_STRV("\t\tChecking if we can merge with range after it: {0}\n",
                 After);
    if (After.merge(NewRange, MergeableRange::Before)) {
      DEBUG_STRV("\t\tMerged {0}\n", After);
      if (Where == Sources.begin()) {
        return;
      }
      // Now check if the new After can be merged into the range before it.
      MergeableRange &Before = *(Where - 1);
      if (Before.merge(After, MergeableRange::After)) {
        // Delete the After range.
        DEBUG_STRV("\t\tAnd merged that into the one before {0}\n", Before);
        Sources.erase(Where);
      }
      return;
    }
  }
  // See if we can merge with the range that's before the new one
  if (Where != Sources.begin()) {
    MergeableRange &Before = *(Where - 1);
    DEBUG_STRV("\t\tChecking if we can merge with range before it: {0}\n",
                 Before);
    if (Before.merge(NewRange, MergeableRange::After)) {
      // No need to check for possible double merge here because by now
      // we know that NewRange has nothing in common with the range
      // after it.
      DEBUG_STRV("\t\tMerged {0}\n", Before);
      return;
    }
  }

  DEBUG_RAW("\t\tInserting new non-overlaping range\n");
  Sources.insert(Where, NewRange);
}

// JSON serializers
void to_json(nlohmann::json &J, const MergeableRange &Range) {
  J = nlohmann::json{{"start", Range.Start},
    {"end", Range.End}
  };
}

void to_json(nlohmann::json &J, const RangeList &Sources) {
  for (const MergeableRange &Range : Sources) {
    J.emplace_back(Range);
  }
}

} // ranges
} // namespace dfsan_util
