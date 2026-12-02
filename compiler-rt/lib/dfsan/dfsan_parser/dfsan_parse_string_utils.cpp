//===-- dfsan_parse_string_utils.cpp -----------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// String utility functions for the parser.
//===----------------------------------------------------------------------===//

#include "dfsan_parse.h"
#include "dfsan_parse_sym.h"
#include "dfsan_parse_logging.h"
#include "dfsan_parse_symstate.h"
#include "dfsan_parse_string_utils.h"
#include "dfsan/dfsan_utils/require.h"

namespace __dfsan {

// Finds a StringExpr containing the passed address in the passed buffer.
// If none is found, returns nullptr.
// XXX: If there are overlapping StringExprs, first one found will be returned.
StringExpr *getStringInBuffer(SymState &State, const BufferOp *Buffer,
                               uint64_t Addr) {
  StringExpr *Str = nullptr;
  for (StringExpr *S : Buffer->Strings) {
    // XXX: Should detect if there are multiple strings containing us
    if (S->containsAddr(Addr)) {
      VERBOSE_STR("Found source string %#lx at address %#lx\n", Addr, S->Addr);
      Str = S;
    }
  }

  return Str;
}

// Finds a StringExpr containing the passed address.
// If no buffer is found at the passed address, or no string in that buffer
// contains that address, returns nullptr.
// XXX: If there are overlapping StringExprs, first one found will be returned.
StringExpr *getStringAt(SymState &State, uint64_t Addr) {
  const BufferOp *Buffer = State.findBuffer(Addr);
  require(Buffer, nullptr);

  return getStringInBuffer(State, Buffer, Addr);
}

} // namespace __dfsan
