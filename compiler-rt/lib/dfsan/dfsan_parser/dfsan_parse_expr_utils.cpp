//===-- dfsan_parse_expr_utils.cpp -------------------------------------==//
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

#include "dfsan_parse.h"
#include "dfsan_parse_sym.h"
#include "dfsan_parse_logging.h"
#include "dfsan_parse_symstate.h"
#include "dfsan_parse_expr_utils.h"

#include "llvm/Support/Casting.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/raw_ostream.h"

using namespace llvm;

namespace __dfsan {

// Check if a z3 expression contains a variable
bool exprContainsVar(z3::expr Expr) {
  if (Expr.is_const() && Expr.decl().decl_kind() == Z3_OP_UNINTERPRETED) {
    return true;
  }

  for (unsigned i = 0; i < Expr.num_args(); i++) {
    if (exprContainsVar(Expr.arg(i))) {
      return true;
    }
  }

  return false;
}

// Gets the expression for the passed LoadOp. First, it traverses the
// Load's memory and collects all the operands.
//
// - If all bytes share one source op: handled directly (input range variable,
//   or a slice of an ExprOp).
// - If bytes come from different source ops, or some bytes are tainted and
//   others are not: concatenate per-byte expressions, placing byte 0 at the
//   low bits (little-endian Z3 convention: Offset=0 = lowest address byte =
//   LSByte = bits 7:0).  Untainted bytes are filled in using the concrete
//   value captured at runtime (LoadOp::ConcreteVal).
// - If the load has untainted bytes and no concrete value is available (e.g.
//   the LoadOp was created by the expression walker rather than from a logged
//   Load message), returns nullopt.

// Returns a concrete 8-bit bitvector for byte index I of a partially-tainted
// load, using the concrete value captured at runtime.  Returns nullopt if no
// concrete value is available.
static std::optional<z3::expr> getConcreteByte(SymState &State, LoadOp *Load,
                                               uint64_t I) {
  if (!Load->ConcreteVal)
    return std::nullopt;
  uint8_t Byte = (*Load->ConcreteVal >> (I * 8)) & 0xFF;
  return State.Ctx.bv_val(Byte, 8);
}

// Returns the expression for byte I of the load: either from the symbolic
// memory map (tainted) or from the concrete value (untainted).
static std::optional<z3::expr> getByteExpr(SymState &State, LoadOp *Load,
                                           uint64_t I) {
  if (Load->Memory.count(I))
    return getExprForByte(State, Load->Memory[I]);
  return getConcreteByte(State, Load, I);
}

// A stored Bool (an i1 that reached memory via a PHI) as a Bits-wide value.
static z3::expr storedBits(z3::context &Ctx, const z3::expr &E,
                           unsigned Bits) {
  if (!E.is_bool())
    return E;
  z3::expr Bit = z3::ite(E, Ctx.bv_val(1, 1), Ctx.bv_val(0, 1));
  return Bits > 1 ? z3::zext(Bit, Bits - 1) : Bit;
}

std::optional<z3::expr> getLoadExpr(SymState &State, LoadOp *Load) {
  VERBOSE_IR(errs() << format(
      "\tGetting expression for Load %p at address %lu and size %lu\n",
      (void *)Load, Load->Addr, Load->Sz));

  // Check if there are any untainted bytes in the load
  bool HasUntainted = false;
  for (uint64_t I = 0; I < Load->Sz; ++I) {
    if (!Load->Memory.count(I)) {
      HasUntainted = true;
      break;
    }
  }

  // If there are untainted bytes, we need the concrete value to fill them in.
  // Without it, we can't build a complete expression.
  //
  // This fires for LoadOps synthesized by InstToExpr::lookupMemoryAt, which
  // don't carry a ConcreteVal (only logged LOAD messages do, via
  // load__process). The walker takes that path when lookupExprFor misses the
  // ops map — i.e. the original load was not logged because its merged shadow
  // byte was zero at load-time (dfsan_log_load early-outs on label==0 &&
  // addr_label==0). By the time the walker revisits the LoadInst, a later
  // memtransfer/store has tainted some of those bytes in State.Memory, so now
  // we see partial taint without the runtime concrete value needed to fill
  // the untainted bytes.
  //
  // Canonical source (observed heavily on mavrelay): the MAVLink MSG-ID read
  // `*(const uint32_t*)p & 0xFFFFFF` in MessageDefinition.h — a 4-byte load
  // over a 3-byte field. The 4th byte is the first payload byte, which a
  // later memtransfer taints from input. At load-time no byte was tainted so
  // no LOAD was logged; at walk-time byte[3] is tainted but byte[0..2] have
  // no recoverable concrete value. Returning nullopt drops precision for this
  // load, but the result is usually about to be masked off anyway.
  if (HasUntainted && !Load->ConcreteVal) {
    WARN(errs() << format(
        "Load %p at address %#lx has untainted bytes but no concrete "
        "value available, can't build expression\n",
        (void *)Load, Load->Addr));
    return std::nullopt;
  }

  // If byte 0 is untainted, we need multi-source concatenation since there's
  // no single source op that covers all bytes.
  if (!Load->Memory.count(0)) {
    auto Byte0Opt = getConcreteByte(State, Load, 0);
    if (!Byte0Opt)
      return std::nullopt;
    z3::expr Result = *Byte0Opt;
    for (uint64_t J = 1; J < Load->Sz; ++J) {
      auto ByteJOpt = getByteExpr(State, Load, J);
      if (!ByteJOpt)
        return std::nullopt;
      Result = z3::concat(*ByteJOpt, Result);
    }
    return Result;
  }

  const MemWrite &Src = Load->Memory[0];

  for (uint64_t I = 1; I < Load->Sz; ++I) {
    if (!Load->Memory.count(I) || Load->Memory[I].SrcOp != Src.SrcOp) {
      // Bytes come from different source ops or some are untainted.
      // Reconstruct the full load expression by concatenating per-byte
      // expressions.  The parser uses the standard little-endian Z3 bitvector
      // convention (same as LLVM IR on x86): Offset=0 is the lowest-address
      // byte, which occupies the LOW bits (bits 7:0) of the result bitvector.
      // To achieve this we accumulate bytes from index 0 upward, placing each
      // successive byte above the previous ones via
      // z3::concat(new_high_byte, accumulated_low_bits).
      auto Byte0Opt = getExprForByte(State, Load->Memory[0]);
      if (!Byte0Opt)
        return std::nullopt;
      z3::expr Result = *Byte0Opt;
      for (uint64_t J = 1; J < Load->Sz; ++J) {
        auto ByteJOpt = getByteExpr(State, Load, J);
        if (!ByteJOpt)
          return std::nullopt;
        Result = z3::concat(*ByteJOpt, Result);
      }
      return Result;
    }
  }

  release_assert(
      !isa<LoadOp>(Src.SrcOp),
      format("Load %p is loading data from another Load %p. "
             "Don't know how to get its expression\n",
             (void *)Load, (void *)Src.SrcOp));

  if (const InputOp *F = dyn_cast<InputOp>(Src.SrcOp)) {
    DEBUG_STR("\tMemory tainted by input at offset %lu, generating"
              "expression\n", Src.Offset);

    return F->getExpr(State.Ctx, Src.Offset, Load->Sz);
  }

  if (const OverReadOp *OOp = dyn_cast<OverReadOp>(Src.SrcOp)) {
    DEBUG_STR(
        "\tMemory tainted by Overread at offset %lu, generating expression\n",
        Src.Offset);
    return OOp->getExpr(State.Ctx, Src.Offset, Load->Sz);
  }

  const ExprOp *E = dyn_cast<ExprOp>(Src.SrcOp);
  release_assert(
      E, format("Load's %p operand %p has unsupported type %d, don't "
                "know how to get its expression\n",
                (void *)Load, (void *)Src.SrcOp, Src.SrcOp->getKind()));

  // An i1 stored through a wider type: zero above bit 0.
  z3::expr Ex = storedBits(State.Ctx, E->Expr, (Src.Offset + Load->Sz) << 3);

  // Now check if the operand's expression has the same size as the load.
  // Otherwise, create an expression which extracts the right bytes from the
  // original one. This can happen if the load is from the middle of the
  // memory written to by the original Op
  uint64_t Sz = Ex.get_sort().bv_size();
  uint64_t LoadSz = Load->Sz << 3;

  if (Sz == LoadSz) {
    return Ex;
  }
  unsigned Offset = Src.Offset << 3;
  unsigned Hi = Sz - 1 - Offset;
  unsigned Lo = Hi - LoadSz + 1;

  VERBOSE_STR("\tLoad size %lu doesn't match operand's expression "
              "size %lu. Offset is %u. Hi %u Lo %u\n",
              LoadSz, Sz, Offset, Hi, Lo);
  return Ex.extract(Hi, Lo);
}

// Get the expression for a single byte in a MemWrite
std::optional<z3::expr> getExprForByte(SymState &State, const MemWrite &MW) {
  release_assert(MW.SrcOp, "Cannot get expression for byte, doesn't have an "
                           "Operation writing to it");

  if (const InputOp *FOp = dyn_cast<InputOp>(MW.SrcOp)) {
    return FOp->getExpr(State.Ctx, MW.Offset, 1);
  }

  if (const OverReadOp *OOp = dyn_cast<OverReadOp>(MW.SrcOp)) {
    return OOp->getExpr(State.Ctx, MW.Offset, 1);
  }

  if (const ExprOp *TheExprOp = dyn_cast<ExprOp>(MW.SrcOp)) {
    z3::expr E = storedBits(State.Ctx, TheExprOp->Expr, (MW.Offset + 1) << 3);
    unsigned Sz = E.get_sort().bv_size();
    if (Sz == 8)
      return E;
    // The ExprOp covers more than one byte (e.g. a 64-bit pointer stored
    // across eight addresses). MW.Offset is the byte index from the lowest
    // address. The parser uses little-endian Z3 bitvectors (Offset=0 is the
    // LSByte at bits 7:0), so the slice for byte Offset starts at bit
    // Offset*8 and ends at Offset*8+7.
    unsigned Lo = MW.Offset << 3;
    unsigned Hi = Lo + 7;
    return E.extract(Hi, Lo);
  }

  if (LoadOp *Load = dyn_cast<LoadOp>(MW.SrcOp)) {
    return getLoadExpr(State, Load);
  }

  errs() << format(
      "FATAL: Couldn't get expression for byte with SrcOp %p with type %d\n",
      (void *)MW.SrcOp, MW.SrcOp->getKind());
  exit(EXIT_FAILURE);
}

} // namespace __dfsan
