//===-- dfsan_parse_string_utils.h -------------------------------------==//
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

#ifndef DFSAN_PARSE_STRING_UTILS_H
#define DFSAN_PARSE_STRING_UTILS_H

#include <cstdint>

namespace __dfsan {

struct SymState;
struct StringExpr;
class BufferOp;

StringExpr *getStringInBuffer(SymState &State, const BufferOp *Buffer,
                               uint64_t Addr);
StringExpr *getStringAt(SymState &State, uint64_t Addr);

} // namespace __dfsan

#endif // DFSAN_PARSE_STRING_UTILS_H
