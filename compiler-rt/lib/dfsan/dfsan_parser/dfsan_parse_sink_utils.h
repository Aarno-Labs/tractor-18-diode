//===-- dfsan_parse_sink_utils.h ---------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Sink utility functions for the parser.
//===----------------------------------------------------------------------===//

#ifndef DFSAN_PARSE_SINK_UTILS_H
#define DFSAN_PARSE_SINK_UTILS_H

#include <cstdint>

namespace llvm {
class Value;
class Instruction;
}

namespace __dfsan {

struct SymState;
struct SinkData;

void addDataSink(SymState &State,
                 std::vector<SinkData::TaintedData> &TaintedBytes,
                 uint64_t Address, llvm::Instruction *Inst,
                 uint64_t WriteSize);
void addDataSink(SymState &State,
                 std::vector<SinkData::TaintedData> &TaintedBytes,
                 uint64_t Address, llvm::Instruction *Inst);

void addMemorySink(SymState &State, uint64_t InstrID, uint64_t PtrAddr,
                   llvm::Value *Ptr, bool IsWriteOp,
                   llvm::Instruction *OrigInst);

void addMemTransferSink(SymState &State, uint64_t InstrID,
                        llvm::Value *DestVal, uint64_t DestAddr,
                        llvm::Value *NumVal, uint64_t Num, uint64_t Width,
                        llvm::Instruction *Inst);

void addOverReadSink(SymState &State, uint64_t InstrID,
                     llvm::Value *SrcVal, uint64_t SrcAddr,
                     llvm::Value *NumVal, uint64_t Num, uint64_t Width,
                     llvm::Instruction *Inst);

} // namespace __dfsan

#endif // DFSAN_PARSE_SINK_UTILS_H
