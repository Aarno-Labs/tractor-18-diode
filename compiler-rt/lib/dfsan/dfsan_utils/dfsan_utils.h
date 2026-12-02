//===-- dfsan_utils.h ------------------------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Random util functions used by various part of the project
//
//===----------------------------------------------------------------------===//

#ifndef _DFSAN_UTILS_H

#define _DFSAN_UTILS_H

#include <string>
#include <set>
#include <z3++.h>

#include "llvm/ADT/SmallString.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/IR/DebugInfo.h"
#include "llvm/IR/Instruction.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/Debug.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Support/FormatVariadic.h"
#include "sanitizer_common/sanitizer_internal_defs.h"

#include "require.h"

#define FATAL_ERR(msg) \
  llvm::errs() << "FATAL: " << __FILE__ << ":" << __LINE__ << ": " << msg;

#define str_err(str) make_error<StringError>(str, inconvertibleErrorCode());

namespace dfsan_util {

struct DebugLevel {
  DebugLevel(unsigned Severity, const std::string Str) : Severity(Severity), Str(Str) {};
  unsigned Severity;
  const std::string Str;
};

#ifndef NDEBUG
template <typename T>
void setDebugTypes(const typename llvm::cl::list<T> &SpecifiedDebugTypes,
                   const typename std::map<T, DebugLevel> &DebugLevelInfo) {
  std::set<llvm::StringRef> Strings;

  for (const T &Opt : SpecifiedDebugTypes) {
    const DebugLevel &Lvl = DebugLevelInfo.at(Opt);
    Strings.insert(Lvl.Str);
    // Look through all the DebugLevels, add anything of lower severity
    for (auto &Entry : DebugLevelInfo) {
      if (Entry.second.Severity < Lvl.Severity) {
        Strings.insert(Entry.second.Str);
      }
    }
  }

  require_void(Strings.size());

  const char *DT[16];
  assert(Strings.size() <= 16 && "Can't have more than 16 debug types");

  int i = 0;
  for (llvm::StringRef String : Strings) {
    DT[i] = String.data();
    i++;
  };

  llvm::DebugFlag = true;
  llvm::setCurrentDebugTypes(DT, Strings.size());
}
#else
#define setDebugTypes(A, B)
#endif

std::string exprToString(z3::expr Expr);
z3::expr exprFromString(const llvm::StringRef Str, z3::context &Ctx);

void setUseDictionarySerializer(bool Use);
bool useDictionarySerializer();

std::string exprToNodeName(z3::expr Expr);
const std::vector<std::pair<std::string, std::string>> &getDictEntries();
void printDictStats();

// Z3 Functions
std::optional<z3::expr> ensureBool(z3::context &, std::optional<z3::expr>);
std::optional<z3::expr> ensureBv(z3::context &, std::optional<z3::expr>,
                                  bool intOk=false);
std::optional<z3::expr> ensureInt(z3::context &, std::optional<z3::expr>);
std::tuple<std::optional<z3::expr>, std::optional<z3::expr>>
ensureBvOrInt(z3::context &Ctx, std::optional<z3::expr> One, std::optional<z3::expr> Two);

// Debug location functions
std::string getPath(const llvm::DILocation *I);

inline const llvm::DILocation *getDebugLoc(const llvm::Instruction *I) {
  return I->getDebugLoc();
}
inline uint32_t getLine(const llvm::DILocation *Loc) {
  return Loc ? Loc->getLine() : 0;
}

inline uint32_t getCol(const llvm::DILocation *Loc) {
  return Loc ? Loc->getColumn() : 0;
}

// STL Interface is bad
namespace stl_interface_fix {
template <typename T>
void doMerge(T &Out, const T &A) {
  Out.insert(A.begin(), A.end());
}

template <typename T, typename... Args>
void doMerge(T &Out, const T &A, Args... args) {
  Out.insert(A.begin(), A.end());
  doMerge(Out, args...);
}

template <typename T>
T setDifference(const T &A, const T &B) {
  T Out;
  std::set_difference(A.begin(), A.end(),
                      B.begin(), B.end(),
                      std::inserter(Out, Out.begin()));
  return Out;
}

template<typename T>
std::string join(const T &collection, std::string delimiter = ",") {
  const std::string Fmtstr = "{0:$[" + delimiter + "]}";
  return llvm::formatv(Fmtstr.c_str(), llvm::make_range(collection.begin(), collection.end()));
}
}  // namespace stl_interface_fix

template <typename T, typename... Args>
static inline T mergeSet(const T &A, Args... args) {
  T Out;
  Out.insert(A.begin(), A.end());
  stl_interface_fix::doMerge(Out, args...);
  return Out;
}

} // dfsan_util

namespace extra_z3 {
  inline std::pair<z3::expr, z3::expr> cast_up(const z3::expr &LHS, const z3::expr &RHS) {
    uint64_t LSz = LHS.get_sort().bv_size();
    uint64_t RSz = RHS.get_sort().bv_size();
    if(LSz > RSz) {
      return std::make_pair(LHS, z3::zext(RHS, LSz - RSz));
    }

    if(RSz > LSz) {
      return std::make_pair(z3::zext(LHS, RSz - LSz), RHS);
    }

    return std::make_pair(LHS, RHS);
  }

  inline z3::expr abs(const z3::expr &E, const z3::expr &IsIntMinPoison) {
    assert(E.is_bv() && "Abs on non-bitvalue?\n");
    assert(IsIntMinPoison.is_bv() && "IsIntMinPoison must be a bitvector\n");
    assert(IsIntMinPoison.get_sort().bv_size() == 1 && "IsIntMinPoison must have size of 1\n");

    unsigned size = E.get_sort().bv_size();

    z3::expr zero_poison = IsIntMinPoison.ctx().bv_val(0, 1);
    bool is_int_min_poison = !z3::eq(IsIntMinPoison, zero_poison);

    if (!is_int_min_poison) {
      // When IsIntMinPoison=0, abs(INT_MIN) is defined (returns INT_MIN),
      // but we don't support that case — assert the input isn't INT_MIN.
      z3::expr one_bit_one = E.ctx().bv_val(1, 1);
      z3::expr size_minus_one_zeros = E.ctx().bv_val(0, size - 1);
      z3::expr int_min = z3::concat(one_bit_one, size_minus_one_zeros);
      assert(!z3::eq(E, int_min) && "E cannot be INT_MIN\n");
    }
    // When IsIntMinPoison=1, the caller declares INT_MIN input as UB,
    // so we model abs() normally without an INT_MIN guard.

    z3::expr zero = E.ctx().bv_val(0, size);
    return z3::ite(E >= zero, E, -E); 
  }

  inline z3::expr max(const z3::expr &LHS, const z3::expr &RHS) {
    assert(LHS.is_bv() && RHS.is_bv() && "Max on non-bitvalues?\n");
    assert(LHS.get_sort().bv_size() == RHS.get_sort().bv_size() && "LHS.size != RHS.size");
    return z3::ite(LHS > RHS, LHS, RHS);
  }

  inline z3::expr min(const z3::expr &LHS, const z3::expr &RHS) {
    assert(LHS.is_bv() && RHS.is_bv() && "Min on non-bitvalues?\n");
    assert(LHS.get_sort().bv_size() == RHS.get_sort().bv_size() && "LHS.size != RHS.size");
    return z3::ite(LHS < RHS, LHS, RHS);
  }

  inline z3::expr umax(const z3::expr &LHS, const z3::expr &RHS) {
    assert(LHS.is_bv() && RHS.is_bv() && "Max on non-bitvalues?\n");
    assert(LHS.get_sort().bv_size() == RHS.get_sort().bv_size() && "LHS.size != RHS.size");
    return z3::ite(z3::ugt(LHS, RHS), LHS, RHS);
  }

  inline z3::expr umin(const z3::expr &LHS, const z3::expr &RHS) {
    assert(LHS.is_bv() && RHS.is_bv() && "Max on non-bitvalues?\n");
    assert(LHS.get_sort().bv_size() == RHS.get_sort().bv_size() && "LHS.size != RHS.size");
    return z3::ite(z3::ult(LHS, RHS), LHS, RHS);
  }

  inline z3::expr bitreverse(const z3::expr &E) {
    assert(E.is_bv() && "Bitreverse on non-bitvalue?\n");

    unsigned size = E.get_sort().bv_size();
    z3::expr result = E.extract(0, 0); // Start with LSB

    // Take next LSB and concat to the end of ongoing chain
    for (unsigned i = 1; i < size; ++i)
      result = z3::concat(result, E.extract(i, i));
    
    return result;
  }

  inline z3::expr bswap(const z3::expr &E) {
    assert(E.is_bv() && "bswap on non-bitvalue?\n");

    unsigned total_bits = E.get_sort().bv_size();
    assert(total_bits % 8 == 0 && "bswap only applies to byte-aligned values\n");

    unsigned num_bytes = total_bits / 8;
    std::vector<z3::expr> bytes;

    // Extract bytes from LSB to MSB: B0, B1, B2, ..., B(n-1)
    for (unsigned i = 0; i < num_bytes; ++i) {
      // Byte i is [i*8 + 7] down to [i*8]
      unsigned low_bit = i * 8;
      unsigned high_bit = low_bit + 7;

      bytes.push_back(E.extract(high_bit, low_bit));
    }

    // 'bytes' vector is now [B0, B1, ..., B(n-1)] (LSB to MSB)
    // Concatenate them in this same order
    z3::expr result = bytes[0];
    for (unsigned i = 1; i < num_bytes; ++i) {
        result = z3::concat(result, bytes[i]);
    }

    return result;
  }

  inline z3::expr ctlz(const z3::expr &E, const z3::expr &IsZeroPoison) {
    assert(E.is_bv() && "ctlz on non-bitvalue?\n");
    assert(IsZeroPoison.is_bv() && "IsZeroPoison must be a bitvector\n");
    assert(IsZeroPoison.get_sort().bv_size() == 1 && "IsZeroPoison must have size of 1\n");

    unsigned size = E.get_sort().bv_size();

    // Default case (all bits zero): ctlz = size. This is the correct value
    // when IsZeroPoison=0; when IsZeroPoison=1 the zero input is UB so any
    // value is acceptable.
    z3::expr result = E.ctx().bv_val(size, size);

    // Iterate from LSB to MSB, wrapping each step in an ite. The last
    // iteration (MSB) becomes the outermost ite, giving higher bits priority:
    // if bit[N-1] is set → 0 leading zeros; if bit[N-2] is set → 1; etc.
    for (unsigned i = 0; i < size; ++i) {
      z3::expr bit = E.extract(i, i);
      z3::expr one = E.ctx().bv_val(1, 1);
      z3::expr leading_zeros = E.ctx().bv_val(size - 1 - i, size);
      result = z3::ite(bit == one, leading_zeros, result);
    }

    return result;
  }

  inline z3::expr cttz(const z3::expr &E, const z3::expr &IsZeroPoison) {
    assert(E.is_bv() && "cttz on non-bitvalue?\n");
    assert(IsZeroPoison.is_bv() && "IsZeroPoison must be a bitvector\n");
    assert(IsZeroPoison.get_sort().bv_size() == 1 && "IsZeroPoison must have size of 1\n");

    unsigned size = E.get_sort().bv_size();

    // Default case (all bits zero): cttz = size. Correct when IsZeroPoison=0;
    // a valid don't-care when IsZeroPoison=1.
    z3::expr result = E.ctx().bv_val(size, size);

    // Iterate from MSB to LSB; the last iteration (bit 0) becomes the
    // outermost ite, giving lower bits priority:
    // if bit[0] is set → 0 trailing zeros; if bit[1] is set → 1; etc.
    for (int i = (int)size - 1; i >= 0; --i) {
      z3::expr bit = E.extract(i, i);
      z3::expr one = E.ctx().bv_val(1, 1);
      z3::expr trailing_zeros = E.ctx().bv_val((unsigned)i, size);
      result = z3::ite(bit == one, trailing_zeros, result);
    }

    return result;
  }

  inline z3::expr ctpop(const z3::expr &E) {
    assert(E.is_bv() && "ctpop on non-bitvalue?\n");

    // Make result size large enough to hold the max count
    unsigned size = E.get_sort().bv_size();
    z3::expr result = E.ctx().bv_val(0, size);

    // Iterate over each bit
    for (unsigned i = 0; i < size; ++i) {
      // Extract the i-th bit
      z3::expr bit = E.extract(i, i);

      // Zero-extend single bit to full size
      z3::expr bit_extended = z3::zext(bit, size - 1);

      // Add the extended bit to current result
      // Equivalent to incrementing count if bit is set
      result = result + bit_extended;
    }

    return result;
  }

  inline z3::expr fshl(const z3::expr &A, const z3::expr &B, const z3::expr &C) {
    assert(A.is_bv() && B.is_bv() && C.is_bv() && "fshl on non-bitvalues?\n");
    unsigned N = A.get_sort().bv_size();
    assert(B.get_sort().bv_size() == N && C.get_sort().bv_size() == N);

    // s = C % N (effective shift; C % N = 0 means no shift → result is A)
    z3::expr s = z3::urem(C, A.ctx().bv_val(N, N));
    // Funnel A:B left by s, take top N bits
    z3::expr shifted = z3::shl(z3::concat(A, B), z3::zext(s, N));
    return shifted.extract(2 * N - 1, N);
  }

  inline z3::expr fshr(const z3::expr &A, const z3::expr &B, const z3::expr &C) {
    assert(A.is_bv() && B.is_bv() && C.is_bv() && "fshr on non-bitvalues?\n");
    unsigned N = A.get_sort().bv_size();
    assert(B.get_sort().bv_size() == N && C.get_sort().bv_size() == N);

    // s = C % N (effective shift; C % N = 0 means no shift → result is B)
    z3::expr s = z3::urem(C, A.ctx().bv_val(N, N));
    // Funnel A:B right by s, take bottom N bits
    z3::expr shifted = z3::lshr(z3::concat(A, B), z3::zext(s, N));
    return shifted.extract(N - 1, 0);
  }
}

#endif /* _DFSAN_UTILS_H */
