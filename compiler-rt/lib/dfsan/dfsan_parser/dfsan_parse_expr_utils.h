//===-- dfsan_parse_expr_utils.h ---------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Expression utility functions for the parser.
//===----------------------------------------------------------------------===//

#ifndef DFSAN_PARSE_EXPR_UTILS_H
#define DFSAN_PARSE_EXPR_UTILS_H

#include <optional>
#include <z3++.h>

namespace __dfsan {

struct SymState;
struct MemWrite;
class LoadOp;

bool exprContainsVar(z3::expr Expr);
std::optional<z3::expr> getLoadExpr(SymState &State, LoadOp *Load);
std::optional<z3::expr> getExprForByte(SymState &State, const MemWrite &MW);

} // namespace __dfsan

#endif // DFSAN_PARSE_EXPR_UTILS_H
