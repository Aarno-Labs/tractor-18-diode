//===-- dfsan_utils.cpp ----------------------------------------------------==//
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

#include <string>
#include <unordered_map>
#include "dfsan_utils.h"
#include "require.h"

#define release_assert(stmt, msg)                                              \
  if (__builtin_expect(!(stmt), 1)) {                                          \
    llvm::errs() << "FATAL: " << __FILE__ << ":" << __LINE__                   \
                 << ": " << msg;                                               \
    exit(EXIT_FAILURE);                                                        \
  }

using namespace llvm;
using namespace dfsan_util;

namespace dfsan_util {

static const std::string __top_level_var_name = "__dfsan_top_level";

static bool UseDictionarySerializer = true;

void setUseDictionarySerializer(bool Use) { UseDictionarySerializer = Use; }
bool useDictionarySerializer() { return UseDictionarySerializer; }

static std::unordered_map<unsigned, std::string> ExprCache;

// Return a string representation of the passed expression in smt2 format.
// We can't just do
// Expr.to_string()
// because we get an 'unsupported' error when we try to parse it back (e.g.
// in python).
// It seems like the smt2 parser assumes you're giving it a full solver?
// So if the expression is a bit-vector, we create the simplest solver possible:
// <__top_level_var_name> == Expr
// If the expression is boolean, then we just add it as-is.
std::string exprToString(z3::expr Expr) {
  release_assert(Expr.is_bv() || Expr.is_bool() || Expr.is_int(),
                 "Only know how to serialize bit-vector, bool or int expressions");

  // Cache keyed by Z3 AST id. Z3 expressions are hash-consed within a context,
  // so structurally identical expressions share the same id. This is safe as
  // long as a single z3::context is used for the whole run (which is the case).
  //
  // Parallelism was attempted: pre-collect unique expressions, translate each
  // via Z3_translate into a per-thread z3::context, then run to_smt2() calls
  // across a thread pool. It made output dramatically slower. Z3_translate does
  // a full deep-copy of the transitive AST closure into the target context —
  // for large expressions this cost far exceeded the to_smt2() savings from
  // parallelism. Z3 contexts are not thread-safe so sharing the source context
  // across threads is not an option either.
  unsigned Id = Expr.id();
  auto It = ExprCache.find(Id);
  if (It != ExprCache.end())
    return It->second;

  z3::solver solver(Expr.ctx());
  if (Expr.is_bool()) {
    solver.add(Expr);
  } else if (Expr.is_bv()) {
    z3::expr Top = Expr.ctx().bv_const(__top_level_var_name.c_str(),
                                       Expr.get_sort().bv_size());
    z3::expr Eq = (Top == Expr);
    solver.add(Eq);
  } else if (Expr.is_int()) {
    z3::expr Top = Expr.ctx().int_const(__top_level_var_name.c_str());
    z3::expr Eq = (Top == Expr);
    solver.add(Eq);
  }

  std::string Result = solver.to_smt2();

  ExprCache.emplace(Id, Result);
  return Result;
}


//===----------------------------------------------------------------------===//
// Dictionary-based custom serializer
//===----------------------------------------------------------------------===//

// Maps Z3 AST id to the name used to reference this node in the dictionary.
// Numerals are mapped to their inline literal (e.g. "(_ bv42 8)") and are not
// added to DictEntries. Everything else gets a "node_<n>" name or, for free
// constants, their actual Z3 symbol name.
static std::unordered_map<unsigned, std::string> DictNodeNames;

// Next <n> for a "node_<n>" name. Z3 ast ids vary from run to run.
static unsigned NextDictNodeNum = 0;

// Ordered list of (name, definition) pairs — one entry per named node, in
// topological order (children before parents). Definitions are raw SMT2
// declare-fun or define-fun strings ready to be emitted verbatim.
static std::vector<std::pair<std::string, std::string>> DictEntries;

static std::string sortToSmt2(Z3_context Ctx, Z3_sort Sort) {
  switch (Z3_get_sort_kind(Ctx, Sort)) {
  case Z3_BV_SORT:
    return "(_ BitVec " + std::to_string(Z3_get_bv_sort_size(Ctx, Sort)) + ")";
  case Z3_BOOL_SORT:
    return "Bool";
  case Z3_INT_SORT:
    return "Int";
  case Z3_FLOATING_POINT_SORT:
    return "(_ FloatingPoint " + std::to_string(Z3_fpa_get_ebits(Ctx, Sort)) +
           " " + std::to_string(Z3_fpa_get_sbits(Ctx, Sort)) + ")";
  case Z3_ROUNDING_MODE_SORT:
    return "RoundingMode";
  default:
    llvm::errs() << "FATAL: Unknown sort kind in custom serializer: "
                 << Z3_get_sort_kind(Ctx, Sort) << "\n";
    exit(EXIT_FAILURE);
  }
}

// Returns the SMT2 operator token for an app decl, including index parameters
// for parameterized ops (extract, extend, repeat, rotate).
static std::string declToSmt2Op(Z3_context Ctx, Z3_func_decl Decl) {
  switch (Z3_get_decl_kind(Ctx, Decl)) {
  // Arithmetic
  case Z3_OP_BADD:  return "bvadd";
  case Z3_OP_BSUB:  return "bvsub";
  case Z3_OP_BMUL:  return "bvmul";
  case Z3_OP_BSDIV: return "bvsdiv";
  case Z3_OP_BUDIV: return "bvudiv";
  case Z3_OP_BSREM: return "bvsrem";
  case Z3_OP_BUREM: return "bvurem";
  // Bitwise
  case Z3_OP_BAND:  return "bvand";
  case Z3_OP_BOR:   return "bvor";
  case Z3_OP_BXOR:  return "bvxor";
  case Z3_OP_BNOT:  return "bvnot";
  case Z3_OP_BNEG:  return "bvneg";
  case Z3_OP_BNAND: return "bvnand";
  case Z3_OP_BNOR:  return "bvnor";
  case Z3_OP_BXNOR: return "bvxnor";
  case Z3_OP_BCOMP: return "bvcomp";
  // Shifts
  case Z3_OP_BSHL:  return "bvshl";
  case Z3_OP_BLSHR: return "bvlshr";
  case Z3_OP_BASHR: return "bvashr";
  // Structural
  case Z3_OP_CONCAT: return "concat";
  case Z3_OP_EXTRACT: {
    unsigned Hi = Z3_get_decl_int_parameter(Ctx, Decl, 0);
    unsigned Lo = Z3_get_decl_int_parameter(Ctx, Decl, 1);
    return "(_ extract " + std::to_string(Hi) + " " + std::to_string(Lo) + ")";
  }
  case Z3_OP_ZERO_EXT: {
    unsigned N = Z3_get_decl_int_parameter(Ctx, Decl, 0);
    return "(_ zero_extend " + std::to_string(N) + ")";
  }
  case Z3_OP_SIGN_EXT: {
    unsigned N = Z3_get_decl_int_parameter(Ctx, Decl, 0);
    return "(_ sign_extend " + std::to_string(N) + ")";
  }
  case Z3_OP_REPEAT: {
    unsigned N = Z3_get_decl_int_parameter(Ctx, Decl, 0);
    return "(_ repeat " + std::to_string(N) + ")";
  }
  case Z3_OP_ROTATE_LEFT: {
    unsigned N = Z3_get_decl_int_parameter(Ctx, Decl, 0);
    return "(_ rotate_left " + std::to_string(N) + ")";
  }
  case Z3_OP_ROTATE_RIGHT: {
    unsigned N = Z3_get_decl_int_parameter(Ctx, Decl, 0);
    return "(_ rotate_right " + std::to_string(N) + ")";
  }
  // Comparison
  case Z3_OP_ULT:  return "bvult";
  case Z3_OP_ULEQ: return "bvule";
  case Z3_OP_UGT:  return "bvugt";
  case Z3_OP_UGEQ: return "bvuge";
  case Z3_OP_SLT:  return "bvslt";
  case Z3_OP_SLEQ: return "bvsle";
  case Z3_OP_SGT:  return "bvsgt";
  case Z3_OP_SGEQ: return "bvsge";
  // Equality / Boolean
  case Z3_OP_EQ:       return "=";
  case Z3_OP_DISTINCT: return "distinct";
  case Z3_OP_NOT:     return "not";
  case Z3_OP_AND:     return "and";
  case Z3_OP_OR:      return "or";
  case Z3_OP_IMPLIES: return "=>";
  case Z3_OP_ITE:     return "ite";
  // Integer conversion
  case Z3_OP_INT2BV: {
    unsigned N = Z3_get_decl_int_parameter(Ctx, Decl, 0);
    return "(_ int2bv " + std::to_string(N) + ")";
  }
  case Z3_OP_BV2INT: return "bv2int";
  // IEEE-754 (FloatingPoint theory)
  case Z3_OP_FPA_ADD:  return "fp.add";
  case Z3_OP_FPA_SUB:  return "fp.sub";
  case Z3_OP_FPA_MUL:  return "fp.mul";
  case Z3_OP_FPA_DIV:  return "fp.div";
  case Z3_OP_FPA_REM:  return "fp.rem";
  case Z3_OP_FPA_FMA:  return "fp.fma";
  case Z3_OP_FPA_NEG:  return "fp.neg";
  case Z3_OP_FPA_ABS:  return "fp.abs";
  case Z3_OP_FPA_SQRT: return "fp.sqrt";
  case Z3_OP_FPA_MIN:  return "fp.min";
  case Z3_OP_FPA_MAX:  return "fp.max";
  case Z3_OP_FPA_ROUND_TO_INTEGRAL: return "fp.roundToIntegral";
  case Z3_OP_FPA_LT:   return "fp.lt";
  case Z3_OP_FPA_LE:   return "fp.leq";
  case Z3_OP_FPA_GT:   return "fp.gt";
  case Z3_OP_FPA_GE:   return "fp.geq";
  case Z3_OP_FPA_EQ:   return "fp.eq";
  case Z3_OP_FPA_IS_NAN:       return "fp.isNaN";
  case Z3_OP_FPA_IS_INF:       return "fp.isInfinite";
  case Z3_OP_FPA_IS_ZERO:      return "fp.isZero";
  case Z3_OP_FPA_IS_NORMAL:    return "fp.isNormal";
  case Z3_OP_FPA_IS_SUBNORMAL: return "fp.isSubnormal";
  case Z3_OP_FPA_IS_NEGATIVE:  return "fp.isNegative";
  case Z3_OP_FPA_IS_POSITIVE:  return "fp.isPositive";
  case Z3_OP_FPA_FP:           return "fp";
  case Z3_OP_FPA_TO_IEEE_BV:   return "fp.to_ieee_bv";
  case Z3_OP_FPA_TO_FP:
  case Z3_OP_FPA_TO_FP_UNSIGNED: {
    // Indexed by the result's exponent/significand widths.
    Z3_sort R = Z3_get_range(Ctx, Decl);
    std::string Op = Z3_get_decl_kind(Ctx, Decl) == Z3_OP_FPA_TO_FP
                         ? "to_fp" : "to_fp_unsigned";
    return "(_ " + Op + " " + std::to_string(Z3_fpa_get_ebits(Ctx, R)) + " " +
           std::to_string(Z3_fpa_get_sbits(Ctx, R)) + ")";
  }
  case Z3_OP_FPA_TO_SBV:
  case Z3_OP_FPA_TO_UBV: {
    Z3_sort R = Z3_get_range(Ctx, Decl);
    std::string Op = Z3_get_decl_kind(Ctx, Decl) == Z3_OP_FPA_TO_SBV
                         ? "fp.to_sbv" : "fp.to_ubv";
    return "(_ " + Op + " " + std::to_string(Z3_get_bv_sort_size(Ctx, R)) + ")";
  }
  default:
    llvm::errs() << "FATAL: Unhandled Z3 decl kind in custom serializer: "
                 << Z3_get_decl_kind(Ctx, Decl) << "\n";
    exit(EXIT_FAILURE);
  }
}

// Recursively ensures Node and all its children are in DictNodeNames/DictEntries
// (bottom-up, so children are always emitted before parents). Returns the
// reference string to use inline when this node appears as a child.
static std::string addToDict(Z3_context Ctx, Z3_ast Node) {
  unsigned Id = Z3_get_ast_id(Ctx, Node);
  auto It = DictNodeNames.find(Id);
  if (It != DictNodeNames.end())
    return It->second;

  // Prevent Z3 from garbage-collecting this node and potentially reusing its
  // ID for a different expression. DictNodeNames is program-lifetime static
  // state, so we never need to call Z3_dec_ref.
  Z3_inc_ref(Ctx, Node);

  Z3_ast_kind Kind = Z3_get_ast_kind(Ctx, Node);

  // Numerals: inline the literal, no dict entry needed.
  if (Kind == Z3_NUMERAL_AST) {
    Z3_sort Sort = Z3_get_sort(Ctx, Node);
    std::string Literal;
    if (Z3_get_sort_kind(Ctx, Sort) == Z3_BV_SORT) {
      unsigned Width = Z3_get_bv_sort_size(Ctx, Sort);
      const char *ValStr = Z3_get_numeral_string(Ctx, Node);
      Literal = "(_ bv" + std::string(ValStr) + " " + std::to_string(Width) + ")";
    } else {
      Literal = std::string(Z3_get_numeral_string(Ctx, Node));
    }
    DictNodeNames.emplace(Id, Literal);
    return Literal;
  }

  if (Kind != Z3_APP_AST) {
    llvm::errs() << "FATAL: Unhandled Z3 AST kind in custom serializer: "
                 << Kind << "\n";
    exit(EXIT_FAILURE);
  }

  Z3_app App = Z3_to_app(Ctx, Node);
  Z3_func_decl Decl = Z3_get_app_decl(Ctx, App);
  unsigned NumArgs = Z3_get_app_num_args(Ctx, App);
  Z3_decl_kind DeclKind = Z3_get_decl_kind(Ctx, Decl);

  // Boolean literals: inline as "true"/"false", no dict entry.
  if (DeclKind == Z3_OP_TRUE) {
    DictNodeNames.emplace(Id, "true");
    return "true";
  }
  if (DeclKind == Z3_OP_FALSE) {
    DictNodeNames.emplace(Id, "false");
    return "false";
  }

  // Nullary FP literals: rounding modes and FP numerals/specials.  Z3's own
  // printer emits them in SMT2 form, which the Python side parses back.
  switch (DeclKind) {
  case Z3_OP_FPA_RM_NEAREST_TIES_TO_EVEN:
  case Z3_OP_FPA_RM_NEAREST_TIES_TO_AWAY:
  case Z3_OP_FPA_RM_TOWARD_POSITIVE:
  case Z3_OP_FPA_RM_TOWARD_NEGATIVE:
  case Z3_OP_FPA_RM_TOWARD_ZERO:
  case Z3_OP_FPA_NUM:
  case Z3_OP_FPA_PLUS_INF:
  case Z3_OP_FPA_MINUS_INF:
  case Z3_OP_FPA_NAN:
  case Z3_OP_FPA_PLUS_ZERO:
  case Z3_OP_FPA_MINUS_ZERO: {
    std::string Literal = Z3_ast_to_string(Ctx, Node);
    DictNodeNames.emplace(Id, Literal);
    return Literal;
  }
  default:
    break;
  }

  // Free constants (0-arg uninterpreted functions like input_0): declare-fun.
  if (NumArgs == 0 && DeclKind == Z3_OP_UNINTERPRETED) {
    std::string Name = Z3_get_symbol_string(Ctx, Z3_get_decl_name(Ctx, Decl));
    std::string Sort = sortToSmt2(Ctx, Z3_get_sort(Ctx, Node));
    DictEntries.emplace_back(Name, "(declare-fun " + Name + " () " + Sort + ")");
    DictNodeNames.emplace(Id, Name);
    return Name;
  }

  // Compound app: recurse into children first (bottom-up), then emit define-fun.
  std::string Body = "(" + declToSmt2Op(Ctx, Decl);
  for (unsigned I = 0; I < NumArgs; I++)
    Body += " " + addToDict(Ctx, Z3_get_app_arg(Ctx, App, I));
  Body += ")";

  // Numbered in emission order (children first), so output is repeatable.
  std::string NodeName = "node_" + std::to_string(NextDictNodeNum++);

  std::string Sort = sortToSmt2(Ctx, Z3_get_sort(Ctx, Node));
  DictEntries.emplace_back(NodeName,
      "(define-fun " + NodeName + " () " + Sort + " " + Body + ")");
  DictNodeNames.emplace(Id, NodeName);
  return NodeName;
}

std::string exprToNodeName(z3::expr Expr) {
  if (!UseDictionarySerializer)
    return exprToString(Expr);
  return addToDict((Z3_context)Expr.ctx(), (Z3_ast)Expr);
}

const std::vector<std::pair<std::string, std::string>> &getDictEntries() {
  return DictEntries;
}

void printDictStats() {
  llvm::errs() << "\n======= DICT STATS ======\n"
               << llvm::format("  unique nodes: %zu\n", DictEntries.size());
}

// Parse a string generated by exprToString back into the original z3 expression.
// If the original expression was a boolean one then it's the top-level expression.
// But if the original expression was a bit-vector one, it will be  wrapped in a
// simple top-level equals operator:
// (= __dfsan_top_level <our expression>)
z3::expr exprFromString(const StringRef Str, z3::context &Ctx) {
  z3::expr_vector Parsed = Ctx.parse_string(Str.data());
  assert(Parsed.size() == 1 && "Expected only one expression at parse time");
  z3::expr Expr = Parsed[0];

  assert(Expr.is_bool() &&
         "Didn't get Boolean top-level expression, where did this come from?");

  if (Expr.num_args() == 1) {
    return Expr;
  }

  // I don't we can have 0-arg or 3-arg expressions??
  assert(Expr.num_args() == 2 &&
         "Got expression with not 1 or 2 children, where did this come from?");

  auto IsDummyVar = [](z3::expr Expr) {
    return Expr.is_const() && (Expr.decl().name().str() == __top_level_var_name);
  };

  z3::expr Target(Ctx);
  if (IsDummyVar(Expr.arg(0))) {
    Target = Expr.arg(1);
  } else if (IsDummyVar(Expr.arg(1))) {
    Target = Expr.arg(0);
  } else {
    // The original expression was a boolean one and we didn't have to
    // wrap it with a dummy var
    return Expr;
  }

  release_assert(Target.is_bv(),
                 "Real expression is not a bitvector, where did this come from?");

  return Target;
}

std::string getPath(const DILocation *Loc) {
  if (!Loc) {
    return "<unknown>";
  }

  const StringRef File = Loc->getFilename();
  // Loc->getFilename() returns the path that was passed in to the llvm
  // invocation, while Loc->getDirectory() returns the path that the
  // user was in when llvm was invoked. If getFilename is relative,
  // joining them gives an absolute path to the file, but if getFilename
  // is absolute, then we want to use it straight
  if(sys::path::is_absolute(File)){
    return File.str();
  }

  SmallString<128> ThePath;
  const StringRef Dir = Loc->getDirectory();
  sys::path::append(ThePath, Dir, File);
  return StringRef(ThePath).str();
}

// Ensures that One and Two are both either BItVector or Int expressions.
// - If either is Bool, it is converted to the other's type
// - If one is BItVector and the other Int, the latter is converted to a BitVector
// - If both are bool, convert both to bitvectors.
std::tuple<std::optional<z3::expr>, std::optional<z3::expr>>
ensureBvOrInt(z3::context &Ctx, std::optional<z3::expr> One, std::optional<z3::expr> Two) {
  // Most common case (i think) is for both to be the same type (bv or int) so get
  // that out of the way.
  if (One->is_bv() && Two->is_bv()) {
    return std::make_tuple(One, Two);
  }
  if (One->is_int() && Two->is_int()) {
    return std::make_tuple(One, Two);
  }
  if (One->is_bool()) {
    if (Two->is_bv()) {
      return std::make_tuple(ensureBv(Ctx, One), Two);
    }
    if (Two->is_int()) {
      return std::make_tuple(ensureInt(Ctx, One), Two);
    }
    if (Two->is_bool()) {
      return std::make_tuple(ensureBv(Ctx, One), ensureBv(Ctx, Two));
    }
  }
  if (Two->is_bool()) {
    if (One->is_bv()) {
      return std::make_tuple(One, ensureBv(Ctx, Two));
    }
    if (One->is_int()) {
      return std::make_tuple(One, ensureInt(Ctx, Two));
    }
  }
  // If one is int and the other bv, convert both to be bv.
  if (One->is_int()) {
    assert(Two->is_bv() && "operand sorts do not match");
    return std::make_tuple(ensureBv(Ctx, One, true), Two);
  }
  assert(One->is_bv() && Two->is_int() && "operand sorts do not match");
  return std::make_tuple(One, ensureBv(Ctx, Two, true));
}

// Turns the passed-in expresion into a bitvector if it's not already.
// We use an if-then-else operation to convert the bool to a bitvector
// of the right size. The python code does something similar, but uses two
// implies operations instead (which go into the implies_cache).
// See breaker/diode_iz3:force_size()
//
// intOk means that for this one time it's okay to convert an
// integer variable to a bit-vector. By default it's false.
//
// XXX: intOk is a temporary hack which allows us to catch places where
// we're blindly calling ensureBv with integer variables. Eventually
// it should be removed
std::optional<z3::expr> ensureBv(z3::context &Ctx, std::optional<z3::expr> Expr, bool intOk) {
  require(Expr, std::nullopt);

  if (Expr->is_bool()) {
    return z3::ite(*Expr, Ctx.bv_val(1, 1), Ctx.bv_val(0, 1));
  }
  if (Expr->is_int()) {
    if (intOk) {
      // c++ doesn't seem to have int2bv so we do by hand :O
      Z3_ast Int2BvAst = Z3_mk_int2bv(Ctx, 64, *Expr);
      z3::expr ExprBv = z3::expr(Ctx, Int2BvAst);
      return ExprBv;
    } else {
      release_assert(false, "enusreBv: Got unexpected int expression");
    }
  }
  release_assert(Expr->is_bv(), "enusreBv: Expr has an unknown type");
  return Expr;
}

std::optional<z3::expr> ensureInt(z3::context &Ctx, std::optional<z3::expr> Expr) {
  require(Expr, std::nullopt);

  // We should never be converting from bv to ints. If there's a conflict we
  // will always resolve towards bv, not ints.
  release_assert(Expr->is_bool() || Expr->is_int(),
                 format("Expr is not bool or int, is it bv? {0}", Expr->is_bv()));

  if (Expr->is_bool()) {
    return z3::ite(*Expr, Ctx.int_val(1), Ctx.int_val(0));
  }
  return Expr;
}

// Turns the passed-in expression into a bool if it's not already.
std::optional<z3::expr> ensureBool(z3::context &Ctx, std::optional<z3::expr> Expr) {
  require(Expr, std::nullopt);

  release_assert(Expr->is_bool() || Expr->is_bv() || Expr->is_int(),
                 "Expr is not bool, bv, or int?");

  if (Expr->is_bv()) {
    return *Expr != Ctx.bv_val(0, Expr->get_sort().bv_size());
  }
  if (Expr->is_int()) {
    return *Expr != Ctx.int_val(0);
  }
  return Expr;
}

} // dfsan_util
