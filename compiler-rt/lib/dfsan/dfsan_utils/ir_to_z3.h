//===-- it_to_z3.h ---------------------------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of LLVMIrToZ3.
//
// Defines an (abstract) InstVisitor which will walk LLVM IR instructions and
// convert them into Z3. Many IR instructions are easily convertable (binary
// ops, casts, cmps, etc...) However, many are not (Loads, PHIs, Selects).
//
// This class only deals with Instructions that are easily convertable. In order
// to handle anything else, two methods are provided: lookupExprFor and
// lookupFallbackExprFor. Both must be overridden in inheriting classes.
//
// LookupExprFor should be the initial go-to for getting unwalkable Instruction's
// expressions. It is checked first thing when a new Instruction is visited.
// This is mosly useful if you have another source for unwalkable instructions or
// are caching walkable instructions or something
//
// LookupFallbackExprFor is the last thing checked -- First, IrToZ3 will check
// if LookupExprFor returns anything. Then, it will try walking the IR itself.
// If both of those fail, it will use LookupFallbackExprFor and return whatever
// that returns. LookupFallbackExprFor is generally used to return constants for
// values whose runtime value is known, but its expresion cannot be calculated
// for whatever reason
//===----------------------------------------------------------------------===//

#ifndef DFSAN_UTIL_IR_TO_Z3_H
#define DFSAN_UTIL_IR_TO_Z3_H

#include <unordered_map>
#include <utility>
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/InstVisitor.h"
#include "llvm/IR/InstrTypes.h"
#include "llvm/IR/Operator.h"
#include "llvm/IR/IntrinsicInst.h"

#include "llvm/Support/Debug.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/raw_ostream.h"

#include "dfsan_utils.h"

namespace dfsan_util {
// Toggle the Z3 simplification fallback in visitLoadInst. Off by default —
// see ir_to_z3.cpp for context. The parser wires this to a cl::opt.
void setSimplifyLoadAddresses(bool On);
// Model IEEE-754 float/double arithmetic, conversions and comparisons with
// Z3's FloatingPoint theory.  Off: FP binops abort the parse as before.
void setModelFloatingPoint(bool On);

class IrToZ3 : public llvm::InstVisitor<IrToZ3, std::optional<z3::expr>> {
protected:
   z3::context &Ctx;

public:
  llvm::DataLayout const *DL;

  // "Real" public methods
  IrToZ3(z3::context &Ctx) : Ctx(Ctx), DL(nullptr) {}
  std::optional<z3::expr> getExprFor(llvm::Value *V);
  virtual ~IrToZ3() {}
   // The things that subclasses have to implement
   virtual std::optional<z3::expr> lookupExprFor(llvm::Value *V) = 0;
   virtual std::optional<z3::expr> lookupFallbackExprFor(llvm::Value *V) = 0;

   // Memo tag: the caller changes it when the same walker serves queries
   // whose answers differ for the same Value (the parser's ExprType).
   unsigned MemoTag = 0;

protected:
   // The main internal entry point.  Memoized per top-level getExprFor call:
   // a walk re-visits shared sub-DAGs (khash bucket rounding, hash message
   // schedules) and without the memo the re-walk is exponential.
   std::optional<z3::expr> visitValue(llvm::Value *V);
   std::optional<z3::expr> visitValueUncached(llvm::Value *V);
   struct MemoKeyHash {
     size_t operator()(const std::pair<llvm::Value *, unsigned> &K) const {
       return std::hash<const void *>()(K.first) ^ (size_t(K.second) * 0x9e3779b97f4a7c15ULL);
     }
   };
   std::unordered_map<std::pair<llvm::Value *, unsigned>,
                      std::optional<z3::expr>, MemoKeyHash> Memo;
   unsigned MemoDepth = 0;
   // ConstExpr visitors
   std::optional<z3::expr> visitGEPOp(llvm::GEPOperator &CGEP);

public:
  // visitInst methods are public only because that's what the InstVisitor
  // we inherit from requires. GetExprFor should be the only entry
  // point
  std::optional<z3::expr> visitBinaryOperator(llvm::BinaryOperator &BO);
  std::optional<z3::expr> visitCastInst(llvm::CastInst &CI);
  std::optional<z3::expr> visitCmpInst(llvm::CmpInst &CI);
  std::optional<z3::expr> visitGetElementPtrInst(llvm::GetElementPtrInst &GEP);
  std::optional<z3::expr> visitLoadInst(llvm::LoadInst &LI);
  std::optional<z3::expr> visitSelectInst(llvm::SelectInst &SI);
  std::optional<z3::expr> visitIntrinsicInst(llvm::IntrinsicInst &II);
  std::optional<z3::expr> visitExtractValueInst(llvm::ExtractValueInst &EVI);
  std::optional<z3::expr> visitCallInst(llvm::CallInst &CI);
  std::optional<z3::expr> visitInstruction(llvm::Instruction &I);

  // Hook for subclasses to provide memory lookup given a concrete address.
  // Called by visitLoadInst after climbing the IR to compute the address.
  virtual std::optional<z3::expr> lookupMemoryAt(llvm::LoadInst &LI,
                                                  uint64_t Addr) {
    return std::nullopt;
  }

protected:
  // Misc protected methods
  inline std::optional<z3::expr> ensureBv(std::optional<z3::expr> Expr) {
    return dfsan_util::ensureBv(Ctx, Expr);
  }

  inline std::optional<z3::expr> ensureBool(std::optional<z3::expr> Expr) {
      return dfsan_util::ensureBool(Ctx, Expr);
  }

  inline bool isSupportedType(llvm::Type *T) {
      return T->isIntegerTy() || T->isPointerTy() || T->isFloatingPointTy();
  }
};
} // namespace dfsan_util
#endif // DFSAN_UTIL_IR_TO_Z3_H
