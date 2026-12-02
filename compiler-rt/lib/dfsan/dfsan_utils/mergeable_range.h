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
// Defines a MergeableRange struct representing ranges of integers which
// can be operated on.
//
//===----------------------------------------------------------------------===//
#ifndef DFSAN_UTIL_MERGEABLE_RANGE_H
#define DFSAN_UTIL_MERGEABLE_RANGE_H

#include "llvm/Support/FormatVariadic.h"

#include <stdint.h>

#include <algorithm>
#include <vector>

#define JSON_NOEXCEPTION
#include "json.hpp"

namespace dfsan_util {
namespace ranges {

// A struct to keep track of ranges of things.
// - We keep track of tainted bytes using a vector of these structs. Each
// struct represents a range of bytes (inclusive on both sides) in the
// source file which are used by tainted operations.
// - We keep track of malloc addresses using a vector of these structs.
struct MergeableRange {
  uint64_t Start;
  uint64_t End;

  bool operator<(MergeableRange const &Other) const {
    return Start < Other.Start;
  }
  bool operator>(MergeableRange const &Other) const {
    return Start > Other.Start;
  }
  bool operator<=(MergeableRange const &Other) const {
    return Start <= Other.Start;
  }
  bool operator>=(MergeableRange const &Other) const {
    return Start >= Other.Start;
  }
  bool operator==(MergeableRange const &Other) const {
    return (Start == Other.Start) && (End == Other.End);
  }
  // Returns true if Other is wholly contained within this. If
  // the ranges are equal, true is also returned.
  bool contains(MergeableRange const &Other) const {
    return (Other.Start >= Start && Other.End <= End);
  }
  // Returns true if the two ranges intersect
  bool intersects(MergeableRange const &Other) const {
    return std::max(Start, Other.Start) <= std::min(End, Other.End);
  }

  enum Direction {
    // Values are on purpose so we can do a quick check for both
    // Before/After and Both.
    Before = 1,
    After = 2,
    Both = 3
  };

  // Tries to merge this range with Other:
  // - if Other is contained within this nothing is done.
  // - if Other intersects this, this becomes the union of the two ranges
  // - if Other is right next to this, this is expanded to encompass both.
  // In all these cases, true is returned. Otherwise nothing changes
  // in this and false is returned.
  //
  // Direction offers a hint so we know not to check if the ranges
  // are next to each other in one or another direction.
  // - Before: We only check if Other is right before us.
  // - After: We only check if Other is right after us.
  // Only pass Both if you're lazy or you really have no clue where
  // Other is in relation to us.
  bool merge(MergeableRange const &Other, Direction Dir = Both) {
    if (contains(Other)) {
      return true;
    }
    // This also covers the case where Other contains us
    if (intersects(Other)) {
      // Compute the union and assign it to us.
      Start = std::min(Start, Other.Start);
      End = std::max(End, Other.End);
      return true;
    }
    if (Dir & After) {
      // Try to see if Other is right after us. We can do == 1
      // because if the borders were the same, the intersection
      // would have caught it.
      if ((Other.Start - End) == 1) {
        End = Other.End;
        return true;
      }
    }
    if (Dir & Before) {
      // Try to see if Other is right before us.
      if ((Start - Other.End) == 1) {
        Start = Other.Start;
        return true;
      }
    }
    return false;
  }

};

typedef std::vector<MergeableRange> RangeList;

void addRange(RangeList &Sources, const MergeableRange &NewRange);
RangeList getUnion(const RangeList &One, const RangeList &Two);

void to_json(nlohmann::json &J, const MergeableRange &Range);
void to_json(nlohmann::json &J, const RangeList &Sources);

} // ranges
} // namespace dfsan_util

// formatv adapters for our custom types
namespace llvm {
  template <> struct format_provider<dfsan_util::ranges::MergeableRange> {
    static void format(const dfsan_util::ranges::MergeableRange &Range, raw_ostream &Stream,
                       StringRef Style) {
      Stream << formatv("{0}-{1}", Range.Start, Range.End);
    }
  };
  template <> struct format_provider<std::vector<dfsan_util::ranges::MergeableRange>> {
    static void format(const std::vector<dfsan_util::ranges::MergeableRange> &T,
                       raw_ostream &Stream, StringRef Style) {
      Stream << formatv("{0:$[;]}", make_range(T.begin(), T.end()));
    }
  };
}

#endif /*DFSAN_UTIL_MERGEABLE_RANGE_H*/
