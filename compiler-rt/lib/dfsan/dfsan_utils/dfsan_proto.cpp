//===-- dfsan_proto.cpp ----------------------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Implementation for protocol handling functions
//
//===----------------------------------------------------------------------===//

#include "dfsan_proto.h"
#include "dfsan_utils.h"

#include "llvm/Support/raw_ostream.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/FormatVariadic.h"

using namespace llvm;
using namespace dfsan_util::dfsan_proto;
using json = nlohmann::json;

//===----------------------------------------------------------------------===//
// Request Functions
//===----------------------------------------------------------------------===//

namespace dfsan_util {
namespace dfsan_proto {

bool statusOk(const nlohmann::json &Msg) {
  if (!Msg.count(fields::Status)) {
    errs() << "Invalid status message sent: '" << Msg.dump() << "'\n";
    return false;
  }

  if (Msg[fields::Status] != "OK") {
    errs() << formatv("{0} NOT OK: '{1}' :(\n", fields::Status, Msg[fields::Status].dump());
    return false;
  }

  return true;
}

std::optional<RequestType> getRequestType(const json &Msg) {
  if (!Msg.count(fields::Request)) {
    errs() << formatv("ERROR: Invalid request received, missing '{0}' field\n",
                      fields::Request);
    return std::nullopt;
  }

  RequestType Request = Msg[fields::Request];
  return Request;
}

// Returns parsed message (as a json object) or None on error. We assume that
// you called `getRequestType` first so there's no need to tell us the type
// of request you're parsing, just its subfields.
bool parseRequest(const json &Msg, const ArrayRef<StringRef> SubFields) {
  for (StringRef Sub : SubFields) {
    if (!Msg.count(std::string(Sub))) {
      errs() << formatv("ERROR: Invalid request received, missing subfield {0}\n", Sub);
      return false;
    }
  }

  // Msg is all good, caller can access it safely.
  return true;
}

//===----------------------------------------------------------------------===//
// Reply Functions
//===----------------------------------------------------------------------===//
bool parseReply(const json &Msg, ReplyType Expected,
                const ArrayRef<StringRef> SubFields) {
  // First check if what we're parsing is an error message. If so
  // print the error reason and fail.
  if (Msg.count(fields::Error)) {
    const std::string ErrorMsg = Msg[fields::Error];
    errs() << formatv("ERROR REPLY: {0}\n", ErrorMsg);
    return false;
  }

  if (!Msg.count(fields::Reply)) {
    errs() << formatv("ERROR: Invalid reply received, missing {0} field\n",
                      fields::Reply);
    return false;
  }

  if (Msg[fields::Reply] != Expected) {
    errs() << format("ERROR: Invalid reply received, got %d, expected %d\n",
                     (int) Msg[fields::Reply], Expected);
    return false;
  }

  for (StringRef Sub : SubFields) {
    if (!Msg.count(std::string(Sub))) {
      errs() << formatv("ERROR: Invalid reply of type {0} received, "
                        "missing subfield {1}\n", (int) Expected, Sub);
      return false;
    }
  }

  // Msg is all good, caller can access it safely.
  return true;
}

std::optional<z3::expr> parseReplyExpression(const json &Msg, z3::context &Ctx) {
  if (!parseReply(Msg, ReplyType::Expression, {subfields::Expression})) {
    return std::nullopt;
  }

  const std::string ExprStr = Msg[subfields::Expression];
  if (ExprStr.empty()) {
    return std::nullopt;
  }

  return dfsan_util::exprFromString(ExprStr, Ctx);
}

} // dfsan_proto
} // dfsan_util
