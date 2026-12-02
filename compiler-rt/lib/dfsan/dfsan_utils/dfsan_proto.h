//===-- dfsan_proto.h ------------------------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Definitions for the protocol exposed by the DFSan parser.
//
//===----------------------------------------------------------------------===//
#ifndef _DFSAN_PROTO_H
#define _DFSAN_PROTO_H

#include <string>
#include <z3++.h>

#include "llvm/ADT/StringRef.h"
#include "llvm/ADT/ArrayRef.h"

#define JSON_NOEXCEPTION
#include "json.hpp"

namespace dfsan_util {
namespace dfsan_proto {

namespace fields {
  const std::string Status = "Status";
  const std::string Error = "Error";
  const std::string Request = "Request";
  const std::string Reply = "Reply";
}

namespace subfields {
  // Request subfields;
  const std::string ID = "ID";
  const std::string FrameID = "FrameID";
  // Reply subfields
  const std::string ListOfFrames = "Frames";
  const std::string Expression = "Expression";
}

// Valid values for RequestType and ReplyType fields
// We don't use enum class because they become a pain in the ass when trying
// to interact with json and formatv.
enum RequestType {
  GetFrames = 1,
  LookupExprFor = 2,
  LookupFallbackExprFor = 3
};

enum ReplyType {
  Frames = 1,
  Expression = 2
};

typedef struct {
  uint64_t ID;
  uint64_t FrameID;
} Lookup;

inline nlohmann::json sendStatus(const std::string &TheStatus="OK") {
  return {{fields::Status, TheStatus}};
}

bool statusOk(const nlohmann::json &Msg);

//===----------------------------------------------------------------------===//
// Request Functions
//===----------------------------------------------------------------------===//

// Returns the type of request in the passed message, or None if something
// goes wrong
std::optional<RequestType> getRequestType(const nlohmann::json &Msg);

bool parseRequest(const nlohmann::json &Msg,
                  const llvm::ArrayRef<llvm::StringRef> SubFields);

inline std::optional<uint64_t> parseGetFrames(const nlohmann::json &Msg) {
  if (!parseRequest(Msg, {subfields::ID})) {
    return std::nullopt;
  }

  // We need to unpack from json before asking Optional to do its magic
  uint64_t ID = Msg[subfields::ID];
  return ID;
}

// The LookupOp and LookupDep messages have the same structure.
inline std::optional<Lookup> parseLookupOpOrDepExpr(const nlohmann::json &Msg) {
  if (!parseRequest(Msg, {subfields::ID, subfields::FrameID})) {
    return std::nullopt;
  }

  return std::optional<Lookup>({(uint64_t)Msg[subfields::ID], (uint64_t)Msg[subfields::FrameID]});
}

// Sends a request of the passed type with the extra payload
inline nlohmann::json request(RequestType Type, nlohmann::json Msg) {
  assert(!Msg.count(fields::Request) && "Message already has a request type");
  Msg[fields::Request] = Type;

  return Msg;
}

inline nlohmann::json requestGetFrames(uint64_t ID) {
  return request(RequestType::GetFrames, {{subfields::ID, ID}});
}

inline nlohmann::json requestLookupExprFor(uint64_t ID, uint64_t FrameID) {
  return request(RequestType::LookupExprFor,
                 {{subfields::ID, ID}, {subfields::FrameID, FrameID}});
}

inline nlohmann::json requestLookupFallbackExprFor(uint64_t ID, uint64_t FrameID) {
  return request(RequestType::LookupFallbackExprFor,
                 {{subfields::ID, ID}, {subfields::FrameID, FrameID}});
}

//===----------------------------------------------------------------------===//
// Reply Functions
//===----------------------------------------------------------------------===//
// Generates an error reply
inline nlohmann::json fail(const std::string &ErrorMsg) {
  return {
    {fields::Error, ErrorMsg}
  };
}

inline nlohmann::json reply(ReplyType Type, nlohmann::json Msg) {
  assert(!Msg.count(fields::Reply) && "Message already has a reply type");
  Msg[fields::Reply] = Type;

  return Msg;
}

typedef std::vector<uint64_t> FrameList;

inline nlohmann::json replyFrameList(const FrameList &List) {
  return reply(ReplyType::Frames, {{subfields::ListOfFrames, List}});
}

inline nlohmann::json replyExpression(const std::string &Expr) {
  return reply(ReplyType::Expression, {{subfields::Expression, Expr}});
}

bool parseReply(const nlohmann::json &Msg, ReplyType Expected,
                const llvm::ArrayRef<llvm::StringRef> SubFields);

std::optional<z3::expr> parseReplyExpression(const nlohmann::json &Msg,
                                              z3::context &Ctx);

inline std::optional<FrameList> parseReplyFrameList(const nlohmann::json &Msg) {
  if (!parseReply(Msg, ReplyType::Frames, {subfields::ListOfFrames})) {
    return std::nullopt;
  }

  // We need to unpack from json before asking Optional to do its magic
  const FrameList TheList = Msg[subfields::ListOfFrames];
  return TheList;
}

} // dfsan_proto
} // dfsan_util

#endif /* _DFSAN_PROTO_H */
