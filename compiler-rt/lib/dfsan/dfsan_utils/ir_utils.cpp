//===-- ir_utils.cpp -------------------------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
//===----------------------------------------------------------------------===//
#include "ir_utils.h"
#include "llvm/DebugInfo/DIContext.h"
#include "llvm/IR/Argument.h"
#include "llvm/IR/DebugInfo.h"
#include "llvm/IR/Instruction.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/FormatVariadic.h"

using namespace llvm;

namespace dfsan_util{
uint64_t getInstructionID(const Instruction *I) {
  if (MDNode *IDNode = I->getMetadata("dfsan.id")) {
    return std::stoull(
        cast<MDString>(IDNode->getOperand(0))->getString().str());
  }
  return 0;
}

// The code is the same as for getInstructionID but we need two
// separate functions because there's no common class between
// GlobalVariable and Instruction which has a getMetadata
// method.
uint64_t getGlobalID(const GlobalVariable *G) {
  if (MDNode *IDNode = G->getMetadata("dfsan.id")) {
    return std::stoull(
        cast<MDString>(IDNode->getOperand(0))->getString().str());
  }
  return 0;
}

uint64_t getArgumentID(const Argument *A) {
  const Function *Func = A->getParent();
  const Module *Mod = Func->getParent();

  NamedMDNode *ModID = Mod->getNamedMetadata("DFSanModuleID");
  assert(ModID && "Failed to find ModuleID");
  NamedMDNode *FnIDs = Mod->getNamedMetadata("FunctionIds");
  assert(FnIDs && "Failed to find FnIDs???");

  unsigned FnID = 0;
  bool found = false;
  for (auto Operand : FnIDs->operands()) {
    Value *FnV = cast<ValueAsMetadata>(Operand->getOperand(0))->getValue();
    if (cast<Function>(FnV) == Func) {
      found = true;
      break;
    }
    ++FnID;
  }
  if (!found) {
    errs() << formatv("FATAL: Couldn't find Function {0}({1}) in FunctionIds "
                      "metadata", Func->getName(), (const void *)Func);
    exit(EXIT_FAILURE);
  }

  uint64_t ModuleLogID = std::stoull(
        cast<MDString>(ModID->getOperand(0)->getOperand(0))->getString().str());
  uint64_t ID = (uint64_t) IDType::ID_ARG |
                (ModuleLogID << 28) |
                (FnID << 8) |
                A->getArgNo();

  return ID;
}

uint64_t getValueID(const Value *V) {
  if (const Instruction *I = dyn_cast<Instruction>(V)){
    return getInstructionID(I);
  }

  if (const GlobalVariable *G = dyn_cast<GlobalVariable>(V)){
    return getGlobalID(G);
  }

  if(const Argument *A = dyn_cast<Argument>(V)){
    return getArgumentID(A);
  }

  return 0;
}

uint32_t getModuleID(uint64_t ID) {
  return (uint32_t)((ID & ID_MODULE_MASK) >> 28);
}

unsigned int getWidth(const Type *T) {
  if (T->isIntegerTy())
    return T->getIntegerBitWidth();

  //XXX: Make this use DataLayout
  if (T->isPointerTy())
    return 64;

  if (T->isFloatingPointTy())
    return T->getPrimitiveSizeInBits();

  errs() << "FATAL: Don't know how to get width of type '" << *T << "'\n";
  assert(false);
  // Bad things should happen from now on
  return (unsigned int) -1;
}

unsigned int getWidth(const Value *V) {
  return getWidth(V->getType());
}

} // namespace dfsan_util
