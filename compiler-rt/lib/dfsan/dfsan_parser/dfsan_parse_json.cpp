//===-- dfsan_parse_json.cpp --------------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// JSON serialization functions for DFSan parser types.
//===----------------------------------------------------------------------===//

#define JSON_NOEXCEPTION
#include "dfsan/dfsan_utils/json.hpp"

#include "llvm/Support/Casting.h"
#include "llvm/Support/raw_ostream.h"

#include "dfsan_parse.h"
#include "dfsan_parse_json.h"
#include "dfsan/dfsan_utils/dfsan_utils.h"

using namespace llvm;
using json = nlohmann::json;

namespace __dfsan {

//===----------------------------------------------------------------------===//
// Branch Operations
//===----------------------------------------------------------------------===//

void to_json(json &J, BranchOp *B) {
  J = json{{"path", B->getPath()},
           {"line", B->getLine()},
           {"col", B->getCol()},
           {"id", B->InstrID},
           {"expression", B->getNodeName()},
  };

  if (!B->Loop.empty()) {
    J["loop"] = B->Loop;
    J["loop_depth"] = B->LoopDepth;
    J["loop_exiting"] = B->LoopExiting;
  }

  if (BoolBranchOp *BB = dyn_cast<BoolBranchOp>(B)) {
    // "direction": the condition carried no label; result only, no constraint.
    J["type"] = BB->Untainted ? "direction" : "bool";
    J["result"] = BB->CondValue;
    if (BB->Continuation)
      J["continuation"] = dfsan_util::exprToNodeName(*BB->Continuation);
    if (B->ExitDir >= 0)
      J["exit_dir"] = (B->ExitDir == 1);
  } else if (SwitchOp *SW = dyn_cast<SwitchOp>(B)) {
    J["type"] = "switch";
    J["value"] = SW->Value;
    J["cases"] = SW->Cases;
    if (B->LoopExiting) {
      J["exit_cases"] = B->ExitCases;
      J["default_exits"] = B->DefaultExits;
    }
  } else {
    errs() << format("FATAL: Unknown BranchOp type for %p: %d\n",
                     (void *)B, B->getKind());
    assert(false && "Unknown BranchOp type");
  }
}

//===----------------------------------------------------------------------===//
// Sinks (alphabetical, with nested types immediately after parent)
//===----------------------------------------------------------------------===//

void to_json(json &J, const Sink *S) {
  if (const SinkData *D = dyn_cast<SinkData>(S)) {
    to_json(J, D);
  } else if (const SinkIndex *I = dyn_cast<SinkIndex>(S)) {
    to_json(J, I);
  } else if (const SinkInput *I = dyn_cast<SinkInput>(S)) {
    to_json(J, I);
  } else if (const SinkLoopIndex *I = dyn_cast<SinkLoopIndex>(S)) {
    to_json(J, I);
  } else if (const SinkMalloc *M = dyn_cast<SinkMalloc>(S)) {
    to_json(J, M);
  } else if (const SinkMemTransfer *M = dyn_cast<SinkMemTransfer>(S)) {
    to_json(J, M);
  } else if (const SinkOverRead *O = dyn_cast<SinkOverRead>(S)) {
    to_json(J, O);
  } else if (const SinkString *Str = dyn_cast<SinkString>(S)) {
    to_json(J, Str);
  } else {
    errs() << format("FATAL: Unknown type %d for Sink %p\n", S->getKind(),
                     (const void *) S);
    exit(EXIT_FAILURE);
  }
}

void to_json(json &J, const SinkData *D) {
  J = json{{"sink_type", "data"},
           {"id", D->InstrID},
           {"size", D->size()},
           {"address", D->Address},
           {"bytes", json(D->Data)},
           {"constraints", json(D->Branches)}};
  if (D->WriteSize)
    J["count"] = D->WriteSize;
  // Either log the stacktrace or the base location.
  if (D->StackTrace.size()) {
    J["stacktrace"] = D->StackTrace;
  } else {
    J["path"] =  D->getPath();
    J["line"] =  D->getLine();
    J["col"] =  D->getCol();
  }
}

void to_json(json &J, const SinkData::TaintedData &T) {
   J = json{{"offset", T.Offset},
            {"expr", dfsan_util::exprToNodeName(T.Expr)}};
}

void to_json(json &J, const SinkIndex *I) {
  J = json{{"sink_type", "alloc_access"},
           {"id", I->InstrID},
           {"index_expr", dfsan_util::exprToNodeName(I->AccessExpr)},
           {"alloc_expr", dfsan_util::exprToNodeName(I->BufferSizeExpr)},
           {"base_addr", I->BufferAddr},
           {"alloc_size", I->BufferSize},
           {"is_write", I->IsWriteOp},
           {"in_loop", I->IsInLoop},
           {"constraints", json(I->Branches)},
           {"path", I->getPath()},
           {"line", I->getLine()},
           {"col", I->getCol()}};
  if(VerboseLoopOutput) {
    J["loop_analysis_failed_because"] =  I->LoopAnalysisFailureReason;
  }
}

void to_json(json &J, const SinkInput *I) {
  J = json{{"sink_type", "input"},
           {"id", I->InstrID},
           {"input_size_expr", dfsan_util::exprToNodeName(I->SizeExpr)},
           {"input_size", I->Size},
           {"dest_expr", dfsan_util::exprToNodeName(I->DestExpr)},
           {"dest_addr", I->Dest},
           {"buffer_size_expr", dfsan_util::exprToNodeName(I->BufferSizeExpr)},
           {"base_addr", I->BufferAddr},
           {"buffer_size", I->BufferSize},
           {"constraints", json(I->Branches)},
           {"stacktrace", I->StackTrace}
  };
}

void to_json(json &J, const SinkLoopIndex *I) {
  json M = json{};
  for(const auto &Elt : I->LoopMaxExprs) {
    M.emplace(Elt.first(), dfsan_util::exprToNodeName(Elt.second));
  }

  J = json{{"sink_type", "loop_access"},
           {"access_expr", dfsan_util::exprToNodeName(I->AccessExpr)},
           {"alloc_expr", dfsan_util::exprToNodeName(I->BufferSizeExpr)},
           {"loop_max_exprs", M},
           {"id", I->InstrID},
           {"base_addr", I->BufferAddr},
           {"alloc_size", I->BufferSize},
           {"is_write", I->IsWriteOp},
           {"constraints", json(I->Branches)},
           {"path", I->getPath()},
           {"line", I->getLine()},
           {"col", I->getCol()}};
}

void to_json(json &J, const SinkMalloc *M) {
  J = json{{"sink_type", "malloc"},
           {"size", M->Size},
           {"address", M->Address},
           {"id", M->InstrID},
           {"expression", M->getNodeName()},
           {"constraints", json(M->Branches)},
           {"stacktrace", M->StackTrace}
  };
}

void to_json(json &J, const SinkMemTransfer *M) {
  J = json{{"sink_type", "memtransfer"},
           {"id", M->InstrID},
           {"index_expr", dfsan_util::exprToNodeName(M->DestExpr)},
           {"index_addr", M->DestAddress},
           {"size_expr", dfsan_util::exprToNodeName(M->SizeExpr)},
           {"transfer_size", M->TransferSize},
           {"alloc_expr", dfsan_util::exprToNodeName(M->BufferSizeExpr)},
           {"base_addr", M->BufferAddr},
           {"alloc_size", M->BufferSize},
           {"constraints", json(M->Branches)},
           {"path", M->getPath()},
           {"line", M->getLine()},
           {"col", M->getCol()}};
}

void to_json(json &J, const SinkOverRead *O) {
   J = json{{"sink_type", "over_read"},
            {"id", O->InstrID},
            {"index_expr", dfsan_util::exprToNodeName(O->SrcExpr)},
            {"index_addr", O->SrcAddress},
            {"size_expr", dfsan_util::exprToNodeName(O->SizeExpr)},
            {"transfer_size", O->TransferSize},
            {"alloc_expr", dfsan_util::exprToNodeName(O->BufferSizeExpr)},
            {"base_addr", O->BufferAddr},
            {"alloc_size", O->BufferSize},
            {"constraints", json(O->Branches)},
            {"path", O->getPath()},
            {"line", O->getLine()},
            {"col", O->getCol()}};
}

void to_json(json &J, const SinkString *SIn) {
  // z3::solver::to_smt2() is not marked as const so we need to do this const_cast
  // aaaaaaaaaaaaaaaaahhhhhhh
  SinkString *S = const_cast<SinkString *>(SIn);

  J = json{{"sink_type", "string"},
           {"id", S->InstrID},
           {"str_addr", S->Addr},
           {"src_expr", dfsan_util::exprToNodeName(S->SrcExpr)},
           // XXX: Nuke this entirely
           {"chars", {}},
           {"buffer_size_expr", dfsan_util::exprToNodeName(S->BufferSizeExpr)},
           {"buffer_addr", S->BufferAddr},
           {"buffer_size", S->BufferSize},
           {"string_name", S->StringName},
           {"constraints", json(S->Branches)},
           {"stacktrace", S->StackTrace}
  };
  if (S->LenExpr) {
    J["len_expr"] = dfsan_util::exprToNodeName(*S->LenExpr);
    J["len"] = S->Len;
  }
}

//===----------------------------------------------------------------------===//
// Info Structures (alphabetical, with nested types immediately after parent)
//===----------------------------------------------------------------------===//

void to_json(json &J, const IndexOfInfo &I) {
  J = json{{"needle", I.Needle},
           {"start_expr", I.Start},
           {"string_name", I.StringVar},
           {"concrete_value", I.ConcreteValue}};
}

void to_json(json &J, const StringInfo &S) {
  J = json{{"address", S.Address},
           {"chars", json(S.Chars)},
           {"length", S.Length}};
}

void to_json(json &J, const StringInfo::TaintedChar &T) {
  J = json{{"offset", T.Offset},
           {"expr", dfsan_util::exprToNodeName(T.Expr)}};
}

} // namespace __dfsan
