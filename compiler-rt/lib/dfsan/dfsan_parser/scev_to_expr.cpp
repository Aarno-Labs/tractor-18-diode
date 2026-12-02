//===-- scev_to_expr.cpp ------------------------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Implementation for scev_to_expr.h
//
//===----------------------------------------------------------------------===//
#include "scev_to_expr.h"
#include "dfsan/dfsan_utils/ir_to_z3.h"
#include "dfsan_parse.h"
#include "dfsan_parse_symstate.h"
#include "loop_handler_sym.h"

using namespace llvm;
using namespace __dfsan;
using namespace dfsan_util;


//===----------------------------------------------------------------------===//
// Scev Visitor
//===----------------------------------------------------------------------===//
std::optional<ScevExpr> ScevToExpr::visitConstant(const SCEVConstant *S) {
  VERBOSE_LOOPS(errs() << "\tGetting Expr for scev constant: " << *S << "\n");
  unsigned Sz = getWidth(S->getType());
  z3::expr Expr = State->Ctx.bv_val((uint64_t) S->getAPInt().getLimitedValue(), Sz);
  VERBOSE_LOOPS(errs() << "\t\tSize is " << Sz << "\n";
          errs() << "\t\tExp is " << Expr.to_string() << "\n");
  return ScevExpr(Expr);
}

#define GET_CAST_INFO(S)                                                      \
  std::optional<ScevExpr> OpExpr =                                                 \
      ensureBvScev(State->Ctx, visit(S->getOperand()));                           \
  require(OpExpr, std::nullopt);                                                      \
  assert(OpExpr->Expr.is_bv() && "Operand's expression is not a bit-vector"); \
                                                                              \
  uint32_t DestSz = getWidth(S->getType());                                   \
  uint32_t SrcSz = getWidth(S->getOperand()->getType());

std::optional<ScevExpr> ScevToExpr::visitTruncateExpr(const SCEVTruncateExpr *S) {
  VERBOSE_LOOPS(errs() << "\tvisiting trunc " << *S << "\n");
  GET_CAST_INFO(S);
  _unused(SrcSz);
  assert(DestSz <= SrcSz && "Invalid Trunc, src width smaller than dest width");
  VERBOSE_LOOPS(errs() << "\tfinished " << *S << "\n");
  VERBOSE_LOOPS(errs() << OpExpr->Expr.extract(DestSz - 1, 0).to_string() << "\n");
  auto extract = [&](z3::expr E) {return E.extract(DestSz - 1, 0);};
  return ScevExpr::mapExpr(extract, std::move(*OpExpr));
}

std::optional<ScevExpr> ScevToExpr::visitZeroExtendExpr(const SCEVZeroExtendExpr *S) {
  VERBOSE_LOOPS(errs() << "\tvisiting zext " << *S << "\n");
  GET_CAST_INFO(S);
  assert(DestSz >= SrcSz && "Invalid ZExt, src width larger than dest width");
  VERBOSE_LOOPS(errs() << "\tfinished " << *S << "\n");
  VERBOSE_LOOPS(errs() << z3::zext(OpExpr->Expr, DestSz - SrcSz).to_string() << "\n");
  auto zext = [&](z3::expr E) {return z3::zext(OpExpr->Expr, DestSz - SrcSz);};
  return ScevExpr::mapExpr(zext, std::move(*OpExpr));
}

std::optional<ScevExpr> ScevToExpr::visitSignExtendExpr(const SCEVSignExtendExpr *S) {
  VERBOSE_LOOPS(errs() << "\tvisiting sext " << *S << "\n");
  GET_CAST_INFO(S);
  assert(DestSz >= SrcSz && "Invalid SExt, src width larger than dest width");
  VERBOSE_LOOPS(errs() << "\tfinished " << *S << "\n");
  VERBOSE_LOOPS(errs() << z3::sext(OpExpr->Expr, DestSz - SrcSz).to_string() << "\n");
  auto sext = [&](z3::expr E) {return z3::sext(OpExpr->Expr, DestSz - SrcSz);};
  return ScevExpr::mapExpr(sext, std::move(*OpExpr));
}
#undef GET_CAST_INFO

std::optional<ScevExpr> ScevToExpr::translateVarargScev(const ScevExprMergeFn &Fn, const SCEVNAryExpr *S) {
  assert(S->getNumOperands() > 0 && "Got scev with 0 operands?");
  std::optional<ScevExpr> Expr = ensureBvScev(State->Ctx, visit(S->getOperand(0)));
  require(Expr, std::nullopt);

  for (unsigned i = 1; i < S->getNumOperands(); i++) {
    std::optional<ScevExpr> OpExpr = ensureBvScev(State->Ctx, visit(S->getOperand(i)));
    require(OpExpr, std::nullopt);

    Expr = ScevExpr::mergeExprs(Fn, std::move(*Expr), std::move(*OpExpr));
  }

  VERBOSE_LOOPS(errs() << "\tfinished " << *S << "\n");
  VERBOSE_LOOPS(errs() << Expr->Expr.to_string() << "\n");

  return Expr;
  }

std::optional<ScevExpr> ScevToExpr::visitAddExpr(const SCEVAddExpr *S) {
  VERBOSE_LOOPS(errs() << "\tvisiting add " << *S << "\n");
  auto add = [](z3::expr a, z3::expr b) { return a + b; };
  return translateVarargScev(add, S);
}

std::optional<ScevExpr> ScevToExpr::visitMulExpr(const SCEVMulExpr *S){
  VERBOSE_LOOPS(errs() << "\tvisiting mul " << *S << "\n");
  auto mul = [](z3::expr a, z3::expr b) { return a * b; };
  return translateVarargScev(mul, S);
}

std::optional<ScevExpr> ScevToExpr::visitSMaxExpr(const SCEVSMaxExpr *S) {
  VERBOSE_LOOPS(errs() << "\tvisiting smax " << *S << "\n");
  auto max = [](z3::expr a, z3::expr b) { return extra_z3::max(a, b); };
  return translateVarargScev(max, S);
}

std::optional<ScevExpr> ScevToExpr::visitUMaxExpr(const SCEVUMaxExpr *S){
  VERBOSE_LOOPS(errs() << "\tvisiting umax " << *S << "\n");
  auto max = [](z3::expr a, z3::expr b) { return extra_z3::umax(a, b); };
  return translateVarargScev(max, S);
}

std::optional<ScevExpr> ScevToExpr::visitSMinExpr(const SCEVSMinExpr *S) {
  VERBOSE_LOOPS(errs() << "\tvisiting smin " << *S << "\n");
  auto min = [](z3::expr a, z3::expr b) { return extra_z3::min(a, b); };
  return translateVarargScev(min, S);
}

std::optional<ScevExpr> ScevToExpr::visitUMinExpr(const SCEVUMinExpr *S){
  VERBOSE_LOOPS(errs() << "\tvisiting umin " << *S << "\n");
  auto min = [](z3::expr a, z3::expr b) { return extra_z3::umin(a, b); };
  return translateVarargScev(min, S);
}

std::optional<ScevExpr> ScevToExpr::visitAddRecExpr(const SCEVAddRecExpr *S){
  VERBOSE_LOOPS(errs() << "\tFound AddRec " << *S << "\n");
  const Loop *L = S->getLoop();
  std::optional<ScevExpr> LoopMaxExpr = State->LoopHandler.lookupIterationsFor(L);
  require_msg(LoopMaxExpr, "Failed to lookup loop iterations\n", std::nullopt);

  const Function *F = L->getHeader()->getParent();
  ScalarEvolution &SE = State->getAnalysisInfo(F)->SE;

  std::optional<ScevExpr> StartExpr = ensureBvScev(State->Ctx, visit(S->getStart()));
  const SCEV *Step = S->getStepRecurrence(SE);

  std::optional<ScevExpr> RecExpr = ensureBvScev(State->Ctx, visit(Step));
  require_stat(StartExpr && RecExpr, "AddRec without analyzible sides",
               std::nullopt);
  assert(StartExpr->Expr.get_sort().bv_size() == RecExpr->Expr.get_sort().bv_size() &&
         "Components of scev should be the same bv width");

  uint32_t ScevSize = StartExpr->Expr.get_sort().bv_size();
  StringRef LoopName = State->LoopHandler.getNameFor(L);
  z3::expr NumIterations = State->Ctx.bv_const(LoopName.str().c_str(), ScevSize);

  VERBOSE_LOOPS(errs() << "\tNumIterations: " << NumIterations.to_string()
                       << "\n\tRecExpr: " << RecExpr->Expr.to_string()
                       << "\n\tStartExpr: " << StartExpr->Expr.to_string() << "\n");

  // Expression is Start + (Rec * <Actual number of iterations the loop takes>)
  z3::expr Expr = (StartExpr->Expr + (NumIterations * (RecExpr->Expr)));

  // Depends on Start, Rec, and the <Maximum number of iteration the loop takes>)
  ExprDeps Deps = dfsan_util::mergeSet(StartExpr->Deps, RecExpr->Deps, LoopMaxExpr->Deps);

  LoopNames Loops = dfsan_util::mergeSet(StartExpr->Loops, RecExpr->Loops, LoopMaxExpr->Loops);
  Loops.insert(LoopName);
  assert(Expr.is_bv() && "Non-bv addrec");
  return ScevExpr(Expr, std::move(Deps), std::move(Loops));
}

std::optional<ScevExpr> ScevToExpr::visitUDivExpr(const SCEVUDivExpr *S) {
  VERBOSE_LOOPS(errs() << "\tvisiting udiv" << *S << "\n");
  std::optional<ScevExpr> LHS = visit(S->getLHS());
  std::optional<ScevExpr> RHS = visit(S->getRHS());
  require(LHS && RHS, std::nullopt);
  VERBOSE_LOOPS(errs() << "\tfinished " << *S << "\n");
  VERBOSE_LOOPS(errs() << z3::udiv(LHS->Expr, RHS->Expr).to_string() << "\n");
  auto udiv = [](z3::expr a, z3::expr b) { return z3::udiv(a, b); };
  return ScevExpr::mergeExprs(udiv, std::move(*LHS), std::move(*RHS));
}

std::optional<ScevExpr> ScevToExpr::visitUnknown(const SCEVUnknown *S) {
  VERBOSE_LOOPS(errs() << "\tvisiting unknown " << *S << "\n");
  Value *V = S->getValue();
  VERBOSE_LOOPS(errs() << "\tV = " << *V << "\n");
  std::optional<z3::expr> Expr = State->getExprFor(V, ExprType::base);
  require(Expr, std::nullopt);
  return ScevExpr(*Expr, V);
}

std::optional<ScevExpr> ScevToExpr::visitVScale(const SCEVVScale *S){
  WARN(errs() << "XXX: Support vscale\n");
  VERBOSE_LOOPS(errs() << "\tvisiting vscale " << *S << "\n");
  return std::nullopt;
}

std::optional<ScevExpr> ScevToExpr::visitPtrToIntExpr(const SCEVPtrToIntExpr *S){
  WARN(errs() << "XXX: Support ptrToInt\n");
  VERBOSE_LOOPS(errs() << "\tvisiting ptrToInt " << *S << "\n");
  return std::nullopt;
}

std::optional<ScevExpr> ScevToExpr::visitSequentialUMinExpr(const SCEVSequentialUMinExpr *S){
  WARN(errs() << "XXX: Support Sequential UMin\n");
  VERBOSE_LOOPS(errs() << "\tvisiting sequential umin " << *S << "\n");
  return std::nullopt;
}
