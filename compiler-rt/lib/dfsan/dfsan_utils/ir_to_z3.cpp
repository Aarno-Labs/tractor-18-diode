//===-- it_to_z3.cpp -------------------------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of LLVMIrToZ3.
//
// All the actual implementations for ir_to_z3.h. See ir_To_z3.h's header
// for details on how to use it
//===----------------------------------------------------------------------===//

#include <cstdlib>
#include "ir_to_z3.h"
#define DEBUG_TYPE "IR_TO_Z3"

#define VERBOSE(x) DEBUG_WITH_TYPE("IR_TO_Z3_VERBOSE", x)

using namespace dfsan_util;

namespace dfsan_util {
// Off by default because calling z3::expr::simplify() on every tainted load
// address is quadratic on loop-heavy traces (addresses reference accumulating
// symbolic state, so the Z3 AST grows and simplify walks the whole tree each
// time). Enable from the parser via --simplify-load-addresses when a trace
// has the specific constant-foldable-arithmetic pattern that needs it (e.g.
// Mavsdk `_M_finish` loads); see visitLoadInst comment.
static bool EnableLoadAddrSimplify = false;
void setSimplifyLoadAddresses(bool On) { EnableLoadAddrSimplify = On; }
static bool EnableFPModel = false;
void setModelFloatingPoint(bool On) { EnableFPModel = On; }
} // namespace dfsan_util
using namespace llvm;

//===----------------------------------------------------------------------===//
// Static Util Functions
//===----------------------------------------------------------------------===//
static uint32_t getWidth(Value *V) {
  Type *T = V->getType();
  if (T->isIntegerTy())
    return T->getIntegerBitWidth();

  //XXX: Make this use DataLayout
  if (T->isPointerTy())
    return 64;

  if (T->isFloatingPointTy())
    return T->getPrimitiveSizeInBits();

  errs() << "FATAL: Don't know how to get width of type '" << *T << "'\n";
  exit(EXIT_FAILURE);
}

//===----------------------------------------------------------------------===//
// IEEE-754 helpers.  Every value in the translator is a bitvector; FP values
// are carried as their IEEE bit pattern (that is what the runtime logs), so
// each FP operation unpacks to a Z3 FP term and packs the result back.
//===----------------------------------------------------------------------===//
static std::optional<z3::sort> fpSortForWidth(z3::context &Ctx, unsigned Bits) {
  if (Bits == 32)
    return Ctx.fpa_sort<32>();
  if (Bits == 64)
    return Ctx.fpa_sort<64>();
  return std::nullopt;
}

static z3::expr fpRNE(z3::context &Ctx) {
  Z3_ast R = Z3_mk_fpa_rne(Ctx);
  Ctx.check_error();
  return z3::expr(Ctx, R);
}

static z3::expr fpRTZ(z3::context &Ctx) {
  Z3_ast R = Z3_mk_fpa_rtz(Ctx);
  Ctx.check_error();
  return z3::expr(Ctx, R);
}

static std::optional<z3::expr> bvToFp(z3::context &Ctx, const z3::expr &Bv) {
  if (!Bv.is_bv())
    return std::nullopt;
  std::optional<z3::sort> S = fpSortForWidth(Ctx, Bv.get_sort().bv_size());
  if (!S)
    return std::nullopt;
  Z3_ast R = Z3_mk_fpa_to_fp_bv(Ctx, Bv, *S);
  Ctx.check_error();
  return z3::expr(Ctx, R);
}

static z3::expr fpToBv(z3::context &Ctx, const z3::expr &Fp) {
  Z3_ast R = Z3_mk_fpa_to_ieee_bv(Ctx, Fp);
  Ctx.check_error();
  return z3::expr(Ctx, R);
}

static z3::expr fpIsNaN(z3::context &Ctx, const z3::expr &Fp) {
  Z3_ast R = Z3_mk_fpa_is_nan(Ctx, Fp);
  Ctx.check_error();
  return z3::expr(Ctx, R);
}

//===----------------------------------------------------------------------===//
// Inst Visitor
//===----------------------------------------------------------------------===//
std::optional<z3::expr> IrToZ3::visitBinaryOperator(BinaryOperator &BO) {
  if (!isSupportedType(BO.getType())) {
    return std::nullopt;
  }

  VERBOSE(errs() << "\tVisiting BinOp " << BO << "\n");
  std::optional<z3::expr> LHS = visitValue(BO.getOperand(0));
  std::optional<z3::expr> RHS = visitValue(BO.getOperand(1));
  if (!LHS || !RHS) {
    VERBOSE(errs() << "\tFailed to get at least one of the operands for" << BO
                   << " returning None\n");
    return std::nullopt;
  }

  std::tie(LHS, RHS) = ensureBvOrInt(Ctx, LHS, RHS);

  VERBOSE(errs() << "\tfinished operands for " << BO << "\n");
  VERBOSE(errs() << "\tLHS = " << LHS->to_string() << "\n");
  VERBOSE(errs() << "\tRHS = " << RHS->to_string() << "\n");

  if (EnableFPModel && BO.getType()->isFloatingPointTy()) {
    std::optional<z3::expr> L = bvToFp(Ctx, *ensureBv(LHS));
    std::optional<z3::expr> R = bvToFp(Ctx, *ensureBv(RHS));
    if (!L || !R) {
      VERBOSE(errs() << "\tUnsupported FP width, returning std::nullopt\n");
      return std::nullopt;
    }
    z3::expr RM = fpRNE(Ctx);
    Z3_ast Res;
    switch (BO.getOpcode()) {
      case Instruction::FAdd: Res = Z3_mk_fpa_add(Ctx, RM, *L, *R); break;
      case Instruction::FSub: Res = Z3_mk_fpa_sub(Ctx, RM, *L, *R); break;
      case Instruction::FMul: Res = Z3_mk_fpa_mul(Ctx, RM, *L, *R); break;
      case Instruction::FDiv: Res = Z3_mk_fpa_div(Ctx, RM, *L, *R); break;
      case Instruction::FRem: Res = Z3_mk_fpa_rem(Ctx, *L, *R); break;
      default:
        errs() << "FATAL: Unknown FP opcode " << BO.getOpcode() << " for binop '"
               << BO << "'\n";
        exit(EXIT_FAILURE);
    }
    Ctx.check_error();
    return fpToBv(Ctx, z3::expr(Ctx, Res));
  }

  switch (BO.getOpcode()) {
    case Instruction::Add:
      return *LHS + *RHS;
    case Instruction::Sub:
      return *LHS - *RHS;
    case Instruction::Mul:
      return *LHS * *RHS;
    case Instruction::UDiv:
      return z3::udiv(*LHS, *RHS);
    case Instruction::SDiv:
      return *LHS / *RHS;
    case Instruction::URem:
      return z3::urem(*LHS, *RHS);
    case Instruction::SRem:
      return z3::srem(*LHS, *RHS);
    case Instruction::Shl:
      return z3::shl(*LHS, *RHS);
    case Instruction::LShr:
      return z3::lshr(*LHS, *RHS);
    case Instruction::AShr:
      return z3::ashr(*LHS, *RHS);
    case Instruction::Or:
      return *LHS | *RHS;
    case Instruction::And:
      return *LHS & *RHS;
    case Instruction::Xor:
      return *LHS ^ *RHS;
    default:
      errs() << "FATAL: Unknown opcode " << BO.getOpcode() << " for binop '"
             << BO << "'\n";
      exit(EXIT_FAILURE);
  }
}

std::optional<z3::expr> IrToZ3::visitIntrinsicInst(IntrinsicInst &II) {

  SmallVector<z3::expr, 2> ArgExprs;
  for (auto &Arg : II.args()) {
    std::optional<z3::expr> Expr = visitValue(Arg);
    if(!Expr)
      return std::nullopt;
    ArgExprs.push_back(*Expr);
  }

  switch(II.getIntrinsicID()) {
    // Standard C/C++ library intrinsics
    case Intrinsic::abs:
      assert(ArgExprs.size() == 2);
      return extra_z3::abs(ArgExprs[0], ArgExprs[1]);
    case Intrinsic::smax:
      assert(ArgExprs.size() == 2);
      return extra_z3::max(ArgExprs[0], ArgExprs[1]);
    case Intrinsic::smin:
      assert(ArgExprs.size() == 2);
      return extra_z3::min(ArgExprs[0], ArgExprs[1]);
    case Intrinsic::umax:
      assert(ArgExprs.size() == 2);
      return extra_z3::umax(ArgExprs[0], ArgExprs[1]);
    case Intrinsic::umin:
      assert(ArgExprs.size() == 2);
      return extra_z3::umin(ArgExprs[0], ArgExprs[1]);

    // Bit manipulation intrinsics
    case Intrinsic::bitreverse:
      assert(ArgExprs.size() == 1);
      return extra_z3::bitreverse(ArgExprs[0]);
    case Intrinsic::bswap:
      assert(ArgExprs.size() == 1);
      return extra_z3::bswap(ArgExprs[0]);
    case Intrinsic::ctlz:
      assert(ArgExprs.size() == 2);
      return extra_z3::ctlz(ArgExprs[0], ArgExprs[1]);
    case Intrinsic::cttz:
      assert(ArgExprs.size() == 2);
      return extra_z3::cttz(ArgExprs[0], ArgExprs[1]);
    case Intrinsic::ctpop:
      assert(ArgExprs.size() == 1);
      return extra_z3::ctpop(ArgExprs[0]);
    case Intrinsic::fshl:
      assert(ArgExprs.size() == 3);
      return extra_z3::fshl(ArgExprs[0], ArgExprs[1], ArgExprs[2]);
    case Intrinsic::fshr:
      // XXX: untested — we tried but couldn't produce llvm.fshr from any C
      // source pattern. Waiting to see one in the wild for a real test.
      errs() << "FSHR INTRINSIC HIT — PLEASE ADD A TEST CASE FOR THIS\n";
      assert(ArgExprs.size() == 3);
      return extra_z3::fshr(ArgExprs[0], ArgExprs[1], ArgExprs[2]);

    // Floating point: clang contracts a*b+c into fmuladd; x86-64 without FMA
    // lowers it back to a separate multiply and add, so model it that way.
    case Intrinsic::fmuladd:
    case Intrinsic::fma: {
      if (!EnableFPModel)
        return std::nullopt;
      assert(ArgExprs.size() == 3);
      std::optional<z3::expr> A = bvToFp(Ctx, *ensureBv(ArgExprs[0]));
      std::optional<z3::expr> B = bvToFp(Ctx, *ensureBv(ArgExprs[1]));
      std::optional<z3::expr> Cc = bvToFp(Ctx, *ensureBv(ArgExprs[2]));
      if (!A || !B || !Cc)
        return std::nullopt;
      z3::expr RM = fpRNE(Ctx);
      Z3_ast Res;
      if (II.getIntrinsicID() == Intrinsic::fma) {
        Res = Z3_mk_fpa_fma(Ctx, RM, *A, *B, *Cc);
      } else {
        Z3_ast Mul = Z3_mk_fpa_mul(Ctx, RM, *A, *B);
        Ctx.check_error();
        Res = Z3_mk_fpa_add(Ctx, RM, z3::expr(Ctx, Mul), *Cc);
      }
      Ctx.check_error();
      return fpToBv(Ctx, z3::expr(Ctx, Res));
    }

    // Unary floating-point math that lowers to an intrinsic: fabs, sqrt and
    // the rounding family (round, roundeven, rint, nearbyint, floor, ceil,
    // trunc).  First seen in the wild as round() in hdr-histogram's
    // hdr_timespec_from_double, where the unhandled intrinsic aborted every
    // trace at the log header.  Each maps onto one Z3 FP primitive; the
    // rounding ones differ only in rounding mode.
    case Intrinsic::fabs:
    case Intrinsic::sqrt:
    case Intrinsic::round:
    case Intrinsic::roundeven:
    case Intrinsic::rint:
    case Intrinsic::nearbyint:
    case Intrinsic::floor:
    case Intrinsic::ceil:
    case Intrinsic::trunc: {
      if (!EnableFPModel)
        return std::nullopt;
      assert(ArgExprs.size() == 1);
      std::optional<z3::expr> A = bvToFp(Ctx, *ensureBv(ArgExprs[0]));
      if (!A)
        return std::nullopt;
      Z3_ast Res;
      switch (II.getIntrinsicID()) {
      case Intrinsic::fabs:
        Res = Z3_mk_fpa_abs(Ctx, *A);
        break;
      case Intrinsic::sqrt:
        Res = Z3_mk_fpa_sqrt(Ctx, fpRNE(Ctx), *A);
        break;
      default: {
        // C round() rounds half away from zero; rint/nearbyint/roundeven use
        // ties-to-even (the default FP environment); floor/ceil/trunc are the
        // directed modes.
        Z3_ast RM;
        switch (II.getIntrinsicID()) {
        case Intrinsic::round:
          RM = Z3_mk_fpa_rna(Ctx);
          break;
        case Intrinsic::floor:
          RM = Z3_mk_fpa_rtn(Ctx);
          break;
        case Intrinsic::ceil:
          RM = Z3_mk_fpa_rtp(Ctx);
          break;
        case Intrinsic::trunc:
          RM = Z3_mk_fpa_rtz(Ctx);
          break;
        default:
          RM = Z3_mk_fpa_rne(Ctx);
          break;
        }
        Ctx.check_error();
        Res = Z3_mk_fpa_round_to_integral(Ctx, z3::expr(Ctx, RM), *A);
        break;
      }
      }
      Ctx.check_error();
      return fpToBv(Ctx, z3::expr(Ctx, Res));
    }

    default:
      errs() << "UNHANDLED INTRINSIC: " << II << "\n";
      return std::nullopt;
  }
}

// __builtin_{add,sub,mul}_overflow lower to llvm.*.with.overflow, whose
// {iN, i1} result is only reachable through extractvalue: element 0 is the
// wrapped arithmetic, element 1 the overflow flag.  The pass logs the call's
// two operands like a BinaryOperator (DataFlowLogger.inc handleIntrinsic),
// so an untainted operand resolves through the deps map here.  First seen
// in libgit2's git__strntol64, where every parsed number was a constant
// until this was modeled.
std::optional<z3::expr> IrToZ3::visitExtractValueInst(ExtractValueInst &EVI) {
  // Diagnostic switch: DFSAN_PARSE_NO_OVERFLOW=1 restores the old behaviour.
  static const bool Disabled = getenv("DFSAN_PARSE_NO_OVERFLOW") != nullptr;
  if (Disabled)
    return std::nullopt;
  IntrinsicInst *II = dyn_cast<IntrinsicInst>(EVI.getAggregateOperand());
  if (!II || EVI.getNumIndices() != 1)
    return std::nullopt;

  Intrinsic::ID ID = II->getIntrinsicID();
  switch (ID) {
    case Intrinsic::sadd_with_overflow:
    case Intrinsic::uadd_with_overflow:
    case Intrinsic::ssub_with_overflow:
    case Intrinsic::usub_with_overflow:
    case Intrinsic::smul_with_overflow:
    case Intrinsic::umul_with_overflow:
      break;
    default:
      return std::nullopt;
  }

  VERBOSE(errs() << "\tVisiting extractvalue of overflow intrinsic " << EVI
                 << "\n");
  std::optional<z3::expr> LHS = ensureBv(visitValue(II->getArgOperand(0)));
  std::optional<z3::expr> RHS = ensureBv(visitValue(II->getArgOperand(1)));
  if (!LHS || !RHS) {
    VERBOSE(errs() << "\tFailed to get at least one operand of " << *II
                   << " returning None\n");
    return std::nullopt;
  }
  z3::expr A = *LHS, B = *RHS;

  unsigned Idx = EVI.getIndices()[0];
  if (Idx == 0) {
    switch (ID) {
      case Intrinsic::sadd_with_overflow:
      case Intrinsic::uadd_with_overflow:
        return A + B;
      case Intrinsic::ssub_with_overflow:
      case Intrinsic::usub_with_overflow:
        return A - B;
      default:
        return A * B;
    }
  }
  if (Idx != 1)
    return std::nullopt;

  // The flag: the operation does not fit the signed or unsigned range.
  // Spelled with plain bitvector operations (not Z3's *_no_overflow
  // predicates): the SMT2 serializer in dfsan_utils.cpp only knows the
  // ordinary bitvector decls.
  unsigned W = A.get_sort().bv_size();
  z3::expr SignA = A.extract(W - 1, W - 1);
  z3::expr SignB = B.extract(W - 1, W - 1);
  switch (ID) {
    case Intrinsic::sadd_with_overflow: {
      z3::expr R = A + B;
      return SignA == SignB && R.extract(W - 1, W - 1) != SignA;
    }
    case Intrinsic::uadd_with_overflow: {
      z3::expr R = z3::zext(A, 1) + z3::zext(B, 1);
      return R.extract(W, W) == Ctx.bv_val(1, 1);
    }
    case Intrinsic::ssub_with_overflow: {
      z3::expr R = A - B;
      return SignA != SignB && R.extract(W - 1, W - 1) != SignA;
    }
    case Intrinsic::usub_with_overflow:
      return z3::ult(A, B);
    case Intrinsic::smul_with_overflow: {
      z3::expr Wide = z3::sext(A, W) * z3::sext(B, W);
      return Wide != z3::sext(A * B, W);
    }
    default: { // umul
      z3::expr Wide = z3::zext(A, W) * z3::zext(B, W);
      return Wide.extract(2 * W - 1, W) != Ctx.bv_val(0, W);
    }
  }
}

// Model C-locale tolower/toupper; other calls degrade via visitInstruction.
std::optional<z3::expr> IrToZ3::visitCallInst(CallInst &CI) {
  // Overriding visitCallInst bypasses InstVisitor's intrinsic dispatch.
  if (auto *II = dyn_cast<IntrinsicInst>(&CI))
    return visitIntrinsicInst(*II);

  Function *Callee = CI.getCalledFunction();
  StringRef Name = Callee ? Callee->getName() : "";

  // Byte-order helpers.  At -O0 glibc's <netinet/in.h> does not inline
  // ntohl/htonl/ntohs/htons (the __bswap_* inlines are only used under
  // __OPTIMIZE__), so they are real calls that the abilist marks
  // `functional`: the runtime propagates the label but there is no
  // expression unless we model them.  libgit2 reads every on-disk integer
  // (pack/idx/midx/commit-graph offsets and chunk tables) through them;
  // without this every such value is a constant in the trace.
  if (Name == "ntohl" || Name == "htonl" || Name == "ntohs" || Name == "htons" ||
      Name == "__bswap_32" || Name == "__bswap_16" || Name == "__bswap_64" ||
      Name == "bswap_32" || Name == "bswap_16" || Name == "bswap_64") {
    VERBOSE(errs() << "\tVisiting byte-swap call " << CI << "\n");
    std::optional<z3::expr> Arg = ensureBv(visitValue(CI.getArgOperand(0)));
    if (!Arg)
      return std::nullopt;
    unsigned W = getWidth(&CI);
    z3::expr V = *Arg;
    unsigned AW = V.get_sort().bv_size();
    if (AW > W)
      V = V.extract(W - 1, 0);
    else if (AW < W)
      V = z3::zext(V, W - AW);
    return extra_z3::bswap(V);
  }

  bool IsToLower = (Name == "tolower");
  if (!IsToLower && Name != "toupper")
    return visitInstruction(CI);

  VERBOSE(errs() << "\tVisiting libc call " << CI << "\n");
  std::optional<z3::expr> Arg = ensureBv(visitValue(CI.getArgOperand(0)));
  if (!Arg)
    return std::nullopt;

  // Signed compare on the sext'ed int arg; out-of-range values pass through.
  unsigned W = Arg->get_sort().bv_size();
  z3::expr Lo = Ctx.bv_val((uint64_t)(IsToLower ? 'A' : 'a'), W);
  z3::expr Hi = Ctx.bv_val((uint64_t)(IsToLower ? 'Z' : 'z'), W);
  z3::expr Delta = Ctx.bv_val((uint64_t)('a' - 'A'), W);
  z3::expr Adjusted = IsToLower ? (*Arg + Delta) : (*Arg - Delta);
  return z3::ite(Lo <= *Arg && *Arg <= Hi, Adjusted, *Arg);
}

// We cheat a little to avoid unnecessary conversions when dealing with int
// expressions. Since ints don't have a size, casts don't make sense on
// them, so if the size is changing then we convert the expression
// to a bit-vector then do the cast. However in some cases the cast is
// actually a no-op (eg. int-to-ptr or ptr-to-int or bitcast). In those
// cases, we let ints go through untouched.
std::optional<z3::expr> IrToZ3::visitCastInst(CastInst &CI) {
  if (!isSupportedType(CI.getType())) {
    return std::nullopt;
  }

  VERBOSE(errs() << "\tVisiting cast " << CI << "\n");
  std::optional<z3::expr> OpExpr = visitValue(CI.getOperand(0));
  if (!OpExpr) {
    return std::nullopt;
  }

  VERBOSE(errs() << "\texpr is " << OpExpr->to_string() << "\n");
  uint32_t DestSz = getWidth(&CI);
  uint32_t SrcSz = getWidth(CI.getOperand(0));
  VERBOSE(errs() << "\tfinished operands for " << CI << "\n");

  switch (CI.getOpcode()) {
    case Instruction::Trunc:
      OpExpr = ensureBv(OpExpr);
      return OpExpr->extract(DestSz - 1, 0);
    case Instruction::ZExt:
      OpExpr = ensureBv(OpExpr);
      return z3::zext(*OpExpr, DestSz - SrcSz);
    case Instruction::SExt:
      OpExpr = ensureBv(OpExpr);
      return z3::sext(*OpExpr, DestSz - SrcSz);
    case Instruction::IntToPtr:
    case Instruction::PtrToInt:
      if (DestSz > SrcSz) {
        // acts like a zext
        OpExpr = ensureBv(OpExpr);
        return z3::zext(*OpExpr, DestSz - SrcSz);
      }

      if (DestSz < SrcSz) {
        // acts like a trunc
        OpExpr = ensureBv(OpExpr);
        return OpExpr->extract(DestSz - 1, 0);
      }

      // acts like a bitcast
      // Basically a no-op, we leave it as whatever type it already
      // is instead of forcing it to be a bv or an int
      return *OpExpr;
    case Instruction::BitCast:
      // Basically a no-op, we leave it as whatever type it already
      // is instead of forcing it to be a bv or an int
      return *OpExpr;
    case Instruction::SIToFP:
    case Instruction::UIToFP: {
      if (!EnableFPModel)
        break;
      OpExpr = ensureBv(OpExpr);
      std::optional<z3::sort> S = fpSortForWidth(Ctx, DestSz);
      if (!S)
        return std::nullopt;
      Z3_ast Res = CI.getOpcode() == Instruction::SIToFP
          ? Z3_mk_fpa_to_fp_signed(Ctx, fpRNE(Ctx), *OpExpr, *S)
          : Z3_mk_fpa_to_fp_unsigned(Ctx, fpRNE(Ctx), *OpExpr, *S);
      Ctx.check_error();
      return fpToBv(Ctx, z3::expr(Ctx, Res));
    }
    case Instruction::FPToSI:
    case Instruction::FPToUI: {
      if (!EnableFPModel)
        break;
      std::optional<z3::expr> F = bvToFp(Ctx, *ensureBv(OpExpr));
      if (!F)
        return std::nullopt;
      // C truncates toward zero on float-to-int conversion.
      Z3_ast Res = CI.getOpcode() == Instruction::FPToSI
          ? Z3_mk_fpa_to_sbv(Ctx, fpRTZ(Ctx), *F, DestSz)
          : Z3_mk_fpa_to_ubv(Ctx, fpRTZ(Ctx), *F, DestSz);
      Ctx.check_error();
      return z3::expr(Ctx, Res);
    }
    case Instruction::FPTrunc:
    case Instruction::FPExt: {
      if (!EnableFPModel)
        break;
      std::optional<z3::expr> F = bvToFp(Ctx, *ensureBv(OpExpr));
      std::optional<z3::sort> S = fpSortForWidth(Ctx, DestSz);
      if (!F || !S)
        return std::nullopt;
      Z3_ast Res = Z3_mk_fpa_to_fp_float(Ctx, fpRNE(Ctx), *F, *S);
      Ctx.check_error();
      return fpToBv(Ctx, z3::expr(Ctx, Res));
    }
    default:
      errs() << "FATAL: Unknown opcode " << CI.getOpcode() << " for cast '"
             << CI << "'\n";
      exit(EXIT_FAILURE);
  }
  // FP conversions with modeling off: taint still propagates at runtime, we
  // just can't build a constraint expression across this boundary.
  VERBOSE(errs() << "\tUnsupported FP cast, returning std::nullopt\n");
  return std::nullopt;
}

std::optional<z3::expr> IrToZ3::visitCmpInst(CmpInst &CI) {
  if (!isSupportedType(CI.getType())) {
    return std::nullopt;
  }

  VERBOSE(errs() << "\tVisiting Cmp " << CI << "\n");

  std::optional<z3::expr> LHS = visitValue(CI.getOperand(0));
  std::optional<z3::expr> RHS = visitValue(CI.getOperand(1));
  if (!LHS || !RHS) {
    VERBOSE(errs() << "\tFailed to get Cmp, returning std::nullopt");
    return std::nullopt;
  }

  std::tie(LHS, RHS) = ensureBvOrInt(Ctx, LHS, RHS);

  VERBOSE(errs() << "\tfinished operands for " << CI << "\n");
  VERBOSE(errs() << "\tLHS = " << LHS->to_string() << "\n");
  VERBOSE(errs() << "\tRHS = " << RHS->to_string() << "\n");
  VERBOSE(errs() << "\tCreating z3 cmp operation\n");
  if (EnableFPModel && CI.isFPPredicate() &&
      CI.getPredicate() != CmpInst::FCMP_UNO) {
    std::optional<z3::expr> L = bvToFp(Ctx, *ensureBv(LHS));
    std::optional<z3::expr> R = bvToFp(Ctx, *ensureBv(RHS));
    if (!L || !R)
      return std::nullopt;
    z3::expr Unord = fpIsNaN(Ctx, *L) || fpIsNaN(Ctx, *R);
    auto Mk = [&](Z3_ast (*F)(Z3_context, Z3_ast, Z3_ast)) {
      Z3_ast Res = F(Ctx, *L, *R);
      Ctx.check_error();
      return z3::expr(Ctx, Res);
    };
    switch (CI.getPredicate()) {
      case CmpInst::FCMP_FALSE: return Ctx.bool_val(false);
      case CmpInst::FCMP_TRUE:  return Ctx.bool_val(true);
      case CmpInst::FCMP_ORD:   return !Unord;
      case CmpInst::FCMP_OEQ:   return Mk(Z3_mk_fpa_eq);
      case CmpInst::FCMP_OGT:   return Mk(Z3_mk_fpa_gt);
      case CmpInst::FCMP_OGE:   return Mk(Z3_mk_fpa_geq);
      case CmpInst::FCMP_OLT:   return Mk(Z3_mk_fpa_lt);
      case CmpInst::FCMP_OLE:   return Mk(Z3_mk_fpa_leq);
      case CmpInst::FCMP_ONE:   return !Unord && !Mk(Z3_mk_fpa_eq);
      case CmpInst::FCMP_UEQ:   return Unord || Mk(Z3_mk_fpa_eq);
      case CmpInst::FCMP_UGT:   return Unord || Mk(Z3_mk_fpa_gt);
      case CmpInst::FCMP_UGE:   return Unord || Mk(Z3_mk_fpa_geq);
      case CmpInst::FCMP_ULT:   return Unord || Mk(Z3_mk_fpa_lt);
      case CmpInst::FCMP_ULE:   return Unord || Mk(Z3_mk_fpa_leq);
      case CmpInst::FCMP_UNE:   return Unord || !Mk(Z3_mk_fpa_eq);
      default: break;
    }
  }
  switch (CI.getPredicate()) {
    case CmpInst::ICMP_EQ:
      return *LHS == *RHS;
    case CmpInst::ICMP_NE:
      return *LHS != *RHS;
    case CmpInst::ICMP_UGT:
      return z3::ugt(*LHS, *RHS);
    case CmpInst::ICMP_UGE:
      return z3::uge(*LHS, *RHS);
    case CmpInst::ICMP_ULT:
      return z3::ult(*LHS, *RHS);
    case CmpInst::ICMP_ULE:
      return z3::ule(*LHS, *RHS);
    case CmpInst::ICMP_SGT:
      return *LHS > *RHS;
    case CmpInst::ICMP_SGE:
      return *LHS >= *RHS;
    case CmpInst::ICMP_SLT:
      return *LHS < *RHS;
    case CmpInst::ICMP_SLE:
      return *LHS <= *RHS;
    case CmpInst::FCMP_UNO: {
      // fcmp uno: at least one operand is NaN. Model bit-level on the raw
      // IEEE pattern: isnan(x) iff (x & abs_mask) > exp_mask, where the
      // sign bit is masked out and any value whose exponent is all-ones
      // with a non-zero mantissa is NaN.
      unsigned Bits = LHS->get_sort().bv_size();
      uint64_t AbsMask, ExpMask;
      if (Bits == 32) {
        AbsMask = 0x7FFFFFFFULL;
        ExpMask = 0x7F800000ULL;
      } else if (Bits == 64) {
        AbsMask = 0x7FFFFFFFFFFFFFFFULL;
        ExpMask = 0x7FF0000000000000ULL;
      } else {
        errs() << "FATAL: Unsupported FP width " << Bits
               << " for fcmp uno '" << CI << "'\n";
        return std::nullopt;
      }
      z3::expr AbsMaskBv = Ctx.bv_val(AbsMask, Bits);
      z3::expr ExpMaskBv = Ctx.bv_val(ExpMask, Bits);
      z3::expr LHSNaN = z3::ugt(*LHS & AbsMaskBv, ExpMaskBv);
      z3::expr RHSNaN = z3::ugt(*RHS & AbsMaskBv, ExpMaskBv);
      return LHSNaN || RHSNaN;
    }
    case CmpInst::FCMP_FALSE:
    case CmpInst::FCMP_OEQ:
    case CmpInst::FCMP_OGT:
    case CmpInst::FCMP_OGE:
    case CmpInst::FCMP_OLT:
    case CmpInst::FCMP_OLE:
    case CmpInst::FCMP_ONE:
    case CmpInst::FCMP_ORD:
    case CmpInst::FCMP_UEQ:
    case CmpInst::FCMP_UGT:
    case CmpInst::FCMP_UGE:
    case CmpInst::FCMP_ULT:
    case CmpInst::FCMP_ULE:
    case CmpInst::FCMP_UNE:
    case CmpInst::FCMP_TRUE:
      // IEEE FP comparisons are not modeled symbolically.
      VERBOSE(errs() << "\tUnsupported FP predicate, returning std::nullopt\n");
      return std::nullopt;
    default:
      errs() << "FATAL: Unknown opcode " << CI.getPredicate() << " for cmp '"
             << CI << "'\n";
      exit(EXIT_FAILURE);
  }
}

std::optional<z3::expr> IrToZ3::visitGetElementPtrInst(GetElementPtrInst &GEP) {
  VERBOSE(errs() << "\tVisiting GEP " << GEP << "\n");
  return visitGEPOp(cast<GEPOperator>(GEP));
}

std::optional<z3::expr> IrToZ3::visitLoadInst(LoadInst &LI) {
  if (!isSupportedType(LI.getType()))
    return std::nullopt;

  // Climb the IR to compute the load address
  std::optional<z3::expr> AddrExprOpt = ensureBv(visitValue(LI.getPointerOperand()));
  if (!AddrExprOpt)
    return std::nullopt;

  // We need a concrete address to look up memory. Fast path: raw numeral
  // extraction, skipping Z3 simplification.
  //
  // Opt-in fall-through (--simplify-load-addresses): some traces produce
  // addresses that are constant-foldable arithmetic (`bvadd(#concrete,
  // bvmul(#concrete, #1))` from Mavsdk `_M_finish`-style loads) that raw
  // extraction can't fold. Calling simplify() on every tainted load was
  // quadratic on loop-heavy traces though, so it stays off by default and
  // is only enabled when a specific trace needs it.
  uint64_t Addr;
  if (Z3_get_numeral_uint64(AddrExprOpt->ctx(), (Z3_ast)*AddrExprOpt, &Addr))
    return lookupMemoryAt(LI, Addr);

  if (!EnableLoadAddrSimplify)
    return std::nullopt;

  z3::expr Simplified = AddrExprOpt->simplify();
  if (!Z3_get_numeral_uint64(Simplified.ctx(), (Z3_ast)Simplified, &Addr))
    return std::nullopt;

  return lookupMemoryAt(LI, Addr);
}

std::optional<z3::expr> IrToZ3::visitGEPOp(GEPOperator &GEP) {
  if (!isSupportedType(GEP.getType())) {
    return std::nullopt;
  }

  Value *PointerVal = GEP.getPointerOperand();
  VERBOSE(errs() << "\tGetting expression for GEP pointer " << *PointerVal << "\n");

  std::optional<z3::expr> Expr = ensureBv(visitValue(PointerVal));
  if (!Expr) {
    VERBOSE(errs() << "\tFailed to get expression for GEP Pointer, returning None\n");
    return std::nullopt;
  }

  VERBOSE(errs() << "\tGot pointer expression " << Expr->to_string() << "\n");

  size_t Sz = Expr->get_sort().bv_size();

  // In, for instance,
  //     getelementptr inbounds [10 x i64], [10 x i64]* %buf, i64 0, i64 %r
  //
  // CurrentType starts off as [10 x i64]*. We check the 0th index (i64 0).
  // Since currentType is a pointer, we add 0 * sizeof([10 x i64]) to Expr,
  // and set currentType to [10 x i64]. We then check the 1st index (i64 %r).
  // Since currentType is an array (a sequentialType), we add expr(%r) *
  // sizeof(i64).
  // Thus, in this case, our expression ends up being expr(%r) * 8

  bool FirstIdx = true;
  Type *CurrentType = PointerVal->getType();
  for (Use &idx_i : GEP.indices()) {
    Value *idx = idx_i.get();

    VERBOSE(errs() << "\tGetting expression for index " << *idx << "\n");

    // Get the expression for this index. Only used in the first
    // two cases
    std::optional<z3::expr> OpExpr = ensureBv(visitValue(idx));
    if (!OpExpr) {
      VERBOSE(errs() << "\tFailed to get expression for GEP idx "
                        << *idx << " returning None\n");
      return std::nullopt;
    }

    VERBOSE(errs() << "\tGot index expression " << OpExpr->to_string() << "\n");

    size_t OpExprSz = OpExpr->get_sort().bv_size();
    if (OpExprSz != Sz) {
      VERBOSE(errs() << format("\tIt doesn't have the right size: %u vs %u, "
                                  "fixing\n", Sz, OpExprSz));
      // Using __builtin_expect() since in theory we should never hit the else side.
      // If we ever do hit it, reconsider this.
      if (__builtin_expect(OpExprSz < Sz, 1)) {
        *OpExpr = z3::zext(*OpExpr, Sz - OpExprSz);
      } else {
        errs() << "FIXME: Don't know what to do when the index's size is larger "
               << "than the pointer size";
        exit(EXIT_FAILURE);
      }
    }
    assert(OpExpr->get_sort().bv_size() == Sz &&
           "Index expression doesn't have the right size");

    // The type of a GEP at any given index can be one of three things
    // (I think) -- a sequence, (array, vector, etc...), a pointer,
    // or a struct. Sequences and pointers are treated the same way
    // -- we get the size of their internal element and multiply
    // it by the expression for the index
    // XXX: UPDATE THIS!^
    // XXX: Add a pointer dereference gep test

    if (FirstIdx) {
      assert(isa<PointerType>(CurrentType) &&
            "The first index of a GEP should be a pointer");
      CurrentType = GEP.getSourceElementType();
      uint64_t offset_size = DL->getTypeAllocSize(CurrentType);
      *Expr = *Expr + (*OpExpr * Ctx.bv_val(offset_size, Sz));
      FirstIdx = false;
    } else if (ArrayType *AT = dyn_cast<ArrayType>(CurrentType)) {
      uint64_t offset_size = DL->getTypeAllocSize(AT->getElementType());
      *Expr = *Expr + (*OpExpr * Ctx.bv_val(offset_size, Sz));
      CurrentType = AT->getElementType();
    } else if (VectorType *VT = dyn_cast<VectorType>(CurrentType)) {
      uint64_t offset_size = DL->getTypeAllocSize(VT->getElementType());
      *Expr = *Expr + (*OpExpr * Ctx.bv_val(offset_size, Sz));
      CurrentType = VT->getElementType();
    } else if (dyn_cast<PointerType>(CurrentType)) {
      errs() << "FATAL: Unsupported GEP " << GEP << ". It has an index '"
             << *idx << "' with a pointer " << *CurrentType << "\n";
      assert(false && "Should not find non-first pointer here");
      return std::nullopt;
      // Get the type of the pointed-to object
      //Type *PointedTo = GetElementPtrInst::getTypeAtIndex(PT, (uint64_t)0);
      //uint64_t offset_size = DL.getTypeAllocSize(PointedTo);
      //*Expr = *Expr + (*OpExpr * Ctx.bv_val((uint64_t) offset_size, Sz));
      //CurrentType = PointedTo;
    } else if (StructType *ST = dyn_cast<StructType>(CurrentType)) {
      // Struct indexes are accessing struct members and thus should
      // be constant or something is very wrong.
      // We get the (constant) offset of the idx-th element, and add
      // that to our total size -- with structs, we don't actually use
      // the expression of the index
      const StructLayout *SL = DL->getStructLayout(ST);
      uint64_t IdxVal = cast<ConstantInt>(idx)->getLimitedValue();
      uint64_t offset = SL->getElementOffset(IdxVal);
      *Expr = *Expr + Ctx.bv_val(offset, Sz);
      CurrentType = ST->getTypeAtIndex(idx);
    } else {
      errs() << "FATAL: Unsupported GEP " << GEP << ". It has an index '"
             << *idx << "' with an unsupported type '" << *CurrentType << "\n";
      assert(false && "Type for index is not a pointer or composite");
      return std::nullopt;
    }
  }

  return Expr;
}

std::optional<z3::expr> IrToZ3::visitSelectInst(SelectInst &SI) {
  if (!isSupportedType(SI.getType())) {
    return std::nullopt;
  }

  VERBOSE(errs() << "\tVisiting select " << SI << "\n");

  std::optional<z3::expr> True = ensureBv(visitValue(SI.getTrueValue()));
  std::optional<z3::expr> False = ensureBv(visitValue(SI.getFalseValue()));
  std::optional<z3::expr> Cond = ensureBool(visitValue(SI.getCondition()));
  if (!True || !False || !Cond) {
    VERBOSE(errs() << "\tFailed to get at least one of the operands for " << SI
                   << " returning None\n");
    return std::nullopt;
  }

  VERBOSE(errs() << "\tfinished operands for " << SI << "\n"
                 << "\tTrue = " << True->to_string() << "\n"
                 << "\tSz(True) = " << True->get_sort().bv_size() << "\n"
                 << "\tFalse = " << False->to_string() << "\n"
                 << "\tSz(False) = " << False->get_sort().bv_size() << "\n"
                 << "\tCond = " << Cond->to_string() << "\n");

  assert(True->get_sort().bv_size() == False->get_sort().bv_size() &&
         "sz(True) != sz(False)");

  return z3::ite(*Cond, *True, *False);
}

// Get an expression for a value.
// - First, we try to look up the expression in the
//   current frame's OpsMap
// - If that fails, we attempt to figure out the expression
//   by walking up the IR. (This can fail if the expresion
//   relies on something we didn't log)
// - If all else fails, we try to get the expresion
//   out of the DepsMap, our list of runtime values
//   of LLVM instructions.
std::optional<z3::expr> IrToZ3::visitValue(Value *V) {
  auto Key = std::make_pair(V, MemoTag);
  auto It = Memo.find(Key);
  if (It != Memo.end())
    return It->second;
  std::optional<z3::expr> R = visitValueUncached(V);
  Memo.emplace(Key, R);
  return R;
}

std::optional<z3::expr> IrToZ3::visitValueUncached(Value *V) {
  VERBOSE(errs() << "\tVisiting Value " << *V << "\n");
  if (!isSupportedType(V->getType()))
    return std::nullopt;

  VERBOSE(errs() << "\tChecking if we already have its expression\n");
  if (std::optional<z3::expr> Expr = lookupExprFor(V)) {
    VERBOSE(errs() << "\t\tLogged expr = " << Expr->to_string() << "\n");
    return Expr;
  }

  if (Instruction *I = dyn_cast<Instruction>(V)) {
    if (std::optional<z3::expr> Expr = visit(I))
      return Expr;

    VERBOSE(errs() << "\tVisiting it didn't give us an expression, "
                         "getting its value from the DepsMap\n");
    return lookupFallbackExprFor(I);
  }

  if (llvm::Argument *A = dyn_cast<llvm::Argument>(V)) {
    // If we get here it means that the argument wasn't logged,
    // but some other instruction depended on it (let's say a binary op),
    // which should have had its actual runtime value and added it
    // to the deps map
    return lookupFallbackExprFor(A);
  }

  if (ConstantInt *CI = dyn_cast<ConstantInt>(V)) {
    VERBOSE(errs() << "\tGetting Expr for constant: " << *CI << "\n");
    uint32_t Sz = getWidth(CI);
    return Ctx.bv_val((uint64_t) CI->getValue().getLimitedValue(), Sz);
  }

  if (ConstantFP *CFP = dyn_cast<ConstantFP>(V)) {
    VERBOSE(errs() << "\tGetting Expr for FP constant: " << *CFP << "\n");
    uint32_t Sz = getWidth(CFP);
    APInt Bits = CFP->getValueAPF().bitcastToAPInt();
    return Ctx.bv_val((uint64_t) Bits.getLimitedValue(), Sz);
  }

  if (isa<ConstantPointerNull>(V)) {
    VERBOSE(errs() << "\tGetting expr for nullptr: " << *V << "\n");
    return Ctx.bv_val((uint64_t) 0, getWidth(V));
  }

  // If we hit here, we're looking at a GetElementPtrConstantExpr
  if (GEPOperator *GEP = dyn_cast<GEPOperator>(V)) {
    VERBOSE(errs() << "\tFound Const GEP. Visiting" << *GEP << "\n");
    return visitGEPOp(*GEP);
  }

  // Constant GlobalValues reach here because lookupExprFor returns
  // nullopt for them (we don't log their address). Model the base address
  // as an opaque symbolic constant, consistent across uses.
  if (isa<GlobalValue>(V)) {
    VERBOSE(errs() << "\tFound GlobalValue\n");
    if (Function *F = dyn_cast<Function>(V)) {
      VERBOSE(errs() << "\t\tGlobalValue is of type Function\n");
      std::string Name = "GVFunc_" + F->getName().str();
      return Ctx.bv_const(Name.c_str(), getWidth(V));
    } else if (GlobalIFunc *GIF = dyn_cast<GlobalIFunc>(V)) {
      VERBOSE(errs() << "\t\tGlobalValue is of type GlobalIFunc\n");
      std::string Name = "GVIFunc_" + GIF->getName().str();
      return Ctx.bv_const(Name.c_str(), getWidth(V));
    } else if (GlobalVariable *GVar = dyn_cast<GlobalVariable>(V)) {
      VERBOSE(errs() << "\t\tGlobalValue is of type GlobalVariable\n");
      std::string Name = "GVVar_" + GVar->getName().str();
      return Ctx.bv_const(Name.c_str(), getWidth(V));
    }
  }

  // XXX: Other constant exprs!


  // Cast constexprs (e.g. ptrtoint of a global) are modeled like the
  // equivalent cast instruction over their operand.
  if (ConstantExpr *CE = dyn_cast<ConstantExpr>(V)) {
    if (CE->isCast()) {
      Instruction *I = CE->getAsInstruction();
      std::optional<z3::expr> Expr = visitCastInst(*cast<CastInst>(I));
      I->deleteValue();
      return Expr;
    }
  }

  // A constexpr is, by definition, constant. This means that we can just use
  // the constant value in the deps map.
  if (ConstantExpr *CE = dyn_cast<ConstantExpr>(V)) {
    VERBOSE(errs() << "\tFound constexpr. Defaulting to deps " << *CE << "\n");
    return std::nullopt;
  }

  if (isa<Constant>(V)) {
    errs() << "FIXME: Found unhandled constant of kind " << V->getValueID() << "\n";
    return std::nullopt;
  }

  errs() << "FATAL: Found unhandled value: " << *V << "\n";
  assert(false);
  return std::nullopt;
}

// This is the generic, catch-all handler. This is only hit when
// we visit() an instruction that I don't have another visit method for.
// We just return None here -- if it was logged as an op or dep, it
// will be looked up above in visitValue
std::optional<z3::expr> IrToZ3::visitInstruction(Instruction &I) {
  return std::nullopt;
}

//===----------------------------------------------------------------------===//
// Non-Visitor Methods
//===----------------------------------------------------------------------===//
// The entry point into the IrToZ3 visitor
std::optional<z3::expr> IrToZ3::getExprFor(Value* V) {
  if (MemoDepth == 0)
    Memo.clear();
  ++MemoDepth;
  std::optional<z3::expr> R = visitValue(V);
  if (--MemoDepth == 0)
    Memo.clear();
  return R;
}
