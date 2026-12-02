//===-- dfsan_parse_json.h ----------------------------------------------==//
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

#ifndef DFSAN_PARSE_JSON_H
#define DFSAN_PARSE_JSON_H

// Need to ensure dfsan_parse.h is included first to avoid circular dependencies
#ifndef DFSAN_PARSE_H
#error "dfsan_parse_json.h should only be included after dfsan_parse.h"
#endif

#define JSON_NOEXCEPTION
#include "dfsan/dfsan_utils/json.hpp"

namespace __dfsan {

// JSON serialization functions - these are defined in dfsan_parse_json.cpp

// Branch operations
void to_json(nlohmann::json &J, BranchOp *B);

// Sinks (alphabetical, with nested types immediately after parent)
void to_json(nlohmann::json &J, const Sink *S);
void to_json(nlohmann::json &J, const SinkData *D);
void to_json(nlohmann::json &J, const SinkData::TaintedData &T);
void to_json(nlohmann::json &J, const SinkIndex *I);
void to_json(nlohmann::json &J, const SinkInput *I);
void to_json(nlohmann::json &J, const SinkLoopIndex *I);
void to_json(nlohmann::json &J, const SinkMalloc *M);
void to_json(nlohmann::json &J, const SinkMemTransfer *M);
void to_json(nlohmann::json &J, const SinkOverRead *O);
void to_json(nlohmann::json &J, const SinkString *SIn);

// Info structures (alphabetical, with nested types immediately after parent)
void to_json(nlohmann::json &J, const IndexOfInfo &I);
void to_json(nlohmann::json &J, const StringInfo &S);
void to_json(nlohmann::json &J, const StringInfo::TaintedChar &T);

} // namespace __dfsan

#endif // DFSAN_PARSE_JSON_H
