//===-- scev_to_expr.h ------------------------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Defines ScevToExpr, which will visit a scev and return an equivilant z3
// expression, or none if it's unanalyzeable (currently just for addRecs)
//
//===----------------------------------------------------------------------===//

#ifndef SCEV_TO_EXPR_H
#define SCEV_TO_EXPR_H

#include "llvm/Analysis/ScalarEvolution.h"
#include "llvm/Analysis/ScalarEvolutionExpressions.h"
#include "dfsan/dfsan_utils/dfsan_utils.h"
#include "dfsan_parse_logging.h"

#include <z3++.h>
#include <set>

namespace __dfsan {
struct SymState;

typedef llvm::SmallPtrSet<llvm::Value *, 4> ExprDeps;
typedef std::set<llvm::StringRef> LoopNames;
typedef std::function<z3::expr(z3::expr, z3::expr)> ScevExprMergeFn;

// ScevExpr is the output of ScevToExpr. It has the expression along with
// extra metadata necessary for later use of the expression
struct ScevExpr {
  // The expression
  z3::expr Expr;
  // What values does this expression assume to be constant?
  ExprDeps Deps;
  // Which loops is this expression parameterized on?
  LoopNames Loops;

  ScevExpr(z3::expr Expr, llvm::Value *V) : Expr(Expr) {
    Deps.insert(V);
  }
  ScevExpr(z3::expr Expr, ExprDeps &&Deps, LoopNames &&Loops) : Expr(Expr), Deps(Deps), Loops(Loops) {}
  ScevExpr(z3::expr Expr) : Expr(Expr) {}

  // Usage is:
  //  auto udiv = [](z3::expr a, z3::expr b) { return z3::udiv(a, b); };
  //  return ScevExpr::mergeExprs(udiv, *LHS, *RHS);
  // In order to divide two scevExprs.
  //
  // Using this means that the deps and loops
  // are always kept current without extra overhead
  //
  // Note that this takes rvalue refs -- the arguments are afterwards
  // left in an unspecified and potentially invalid state.
  template <typename F>
  static inline ScevExpr mergeExprs(const F &Fn, ScevExpr &&LHS,
				    ScevExpr &&RHS) {
    return ScevExpr(Fn(LHS.Expr, RHS.Expr), dfsan_util::mergeSet(LHS.Deps, RHS.Deps),
                    dfsan_util::mergeSet(LHS.Loops, RHS.Loops));
  }

  // Usage is:
  //  auto extract = [&](z3::expr E) {return E.extract(DestSz - 1, 0);};
  //  return ScevExpr::mapExpr(extract, *OpExpr);
  // In order to extract a scevExpr
  //
  // Using this trasfers over the deps and loops without having to
  // worry about them
  //
  // Note that this takes an rvalue ref -- the argument is afterwards
  // left in an unspecified and potentially invalid state.
  template <typename T>
  static inline ScevExpr mapExpr(const T &Fn, ScevExpr &&SE) {
    return ScevExpr(Fn(SE.Expr), std::move(SE.Deps), std::move(SE.Loops));
  }
};

class ScevToExpr : public llvm::SCEVVisitor<ScevToExpr, std::optional<ScevExpr>> {
  friend struct SymState;
  SymState *State = nullptr;
  public:
    std::optional<ScevExpr> visitConstant(const llvm::SCEVConstant *S);
    std::optional<ScevExpr> visitTruncateExpr(const llvm::SCEVTruncateExpr *S);
    std::optional<ScevExpr> visitZeroExtendExpr(const llvm::SCEVZeroExtendExpr *S);
    std::optional<ScevExpr> visitSignExtendExpr(const llvm::SCEVSignExtendExpr *S);
    std::optional<ScevExpr> visitAddExpr(const llvm::SCEVAddExpr *S);
    std::optional<ScevExpr> visitMulExpr(const llvm::SCEVMulExpr *S);
    std::optional<ScevExpr> visitUDivExpr(const llvm::SCEVUDivExpr *S);
    std::optional<ScevExpr> visitAddRecExpr(const llvm::SCEVAddRecExpr *S);
    std::optional<ScevExpr> visitSMaxExpr(const llvm::SCEVSMaxExpr *S);
    std::optional<ScevExpr> visitUMaxExpr(const llvm::SCEVUMaxExpr *S);
    std::optional<ScevExpr> visitSMinExpr(const llvm::SCEVSMinExpr *S);
    std::optional<ScevExpr> visitUMinExpr(const llvm::SCEVUMinExpr *S);
    std::optional<ScevExpr> visitUnknown(const llvm::SCEVUnknown *S);
    std::optional<ScevExpr> visitVScale(const llvm::SCEVVScale *S);
    std::optional<ScevExpr> visitPtrToIntExpr(const llvm::SCEVPtrToIntExpr *S);
    std::optional<ScevExpr> visitSequentialUMinExpr(const llvm::SCEVSequentialUMinExpr *S);
  private:
    std::optional<ScevExpr> translateVarargScev(const ScevExprMergeFn &Fn, const llvm::SCEVNAryExpr *S);
};

inline std::optional<ScevExpr> ensureBvScev(z3::context &Ctx, std::optional<ScevExpr> Expr) {
  require(Expr, std::nullopt);
  return ScevExpr(*dfsan_util::ensureBv(Ctx, Expr->Expr), std::move(Expr->Deps), std::move(Expr->Loops));
}

// XXX: Commenting out because it's currently unused
// inline std::optional<ScevExpr> ensureBoolScev(z3::context &Ctx, std::optional<ScevExpr> Expr) {
//   require(Expr, std::nullopt);
//   return ScevExpr(*dfsan_util::ensureBool(Ctx, Expr->Expr), std::move(Expr->Deps), std::move(Expr->Loops));
// }

} // __dfsan

#endif // SCEV_TO_EXPR_H
