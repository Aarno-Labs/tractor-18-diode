//===-- dfsan_parse_common.h ----------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Declarations of functions and structs that all message processing modules
// can use.
//===----------------------------------------------------------------------===//
#ifndef DFSAN_PARSE_COMMON_H

#define DFSAN_PARSE_COMMON_H

#include <assert.h>
#include <stdlib.h>
#include <string>

#include "llvm/Analysis/AssumptionCache.h"
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/Analysis/TargetLibraryInfo.h"
#include "llvm/Analysis/ScalarEvolution.h"
#include "llvm/Analysis/ScalarEvolutionExpressions.h"
#include "llvm/IR/DebugInfo.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/LegacyPassManager.h"

#include "dfsan_parse.h"
#include "dfsan/dfsan_utils/mergeable_range.h"
#include "dfsan/dfsan_utils/ir_utils.h"

namespace __dfsan {

// Forward declaration so we can keep State in the central header
struct State;

// For RSI
typedef dfsan_util::ranges::MergeableRange ParserRange;
typedef dfsan_util::ranges::RangeList RangeList;

typedef struct _InputFnInfo {
  u64 id;
  u32 size_arg_num;
  u64 size;
  u32 dest_arg_num;
  u64 dest_addr;
  u32 size_label;
  u32 dest_label;
  u32 num_frames;
  const char **frames;
} InputFnInfo;

typedef struct _MallocInfo {
  u64 id;
  u32 size_arg_num;
  u64 size;
  u64 address;
  u32 label;
  u32 num_frames;
  const char **frames;
} MallocInfo;

typedef struct _CallocInfo {
  u64 id;
  u32 size_arg_num;
  u32 nmemb_arg_num;
  u64 size;
  u64 nmemb;
  u64 address;
  u32 nmemb_label;
  u32 size_label;
  u32 num_frames;
  const char **frames;
} CallocInfo;

typedef struct _StrCpyInfo {
  u64 id;
  u64 dest;
  u64 src;
  u64 size;
  u32 dest_arg_num;
  u32 src_arg_num;
  u32 num_frames;
  const char **frames;
} StrCpyInfo;

typedef struct _StrnCpyInfo {
  u64 id;
  u64 dest;
  u64 src;
  u64 str_size;
  u64 max_size;
  u32 max_size_arg_num;
  u32 max_size_label;
  u32 dest_arg_num;
  u32 src_arg_num;
  u32 num_frames;
  const char **frames;
} StrnCpyInfo;

typedef struct _StrIndexOfInfo {
  u64 id;
  u32 str_arg_num;
  u64 str_addr;
  u64 str_len;
  u64 substr_len;
  u64 ret_ptr;
  const char *substr;
} StrIndexOfInfo;

typedef struct _MemCmpInfo {
  u64 id;
  u64 s1;
  u64 s2;
  u64 n;
  u64 bytes_read;
  u8  case_insensitive; // 1 for strcasecmp/strncasecmp, 0 otherwise
  const uint8_t *s1_bytes; // points into serialization buffer, n bytes
  const uint8_t *s2_bytes; // points into serialization buffer, n bytes
} MemCmpInfo;

typedef struct _SprintfInfo {
  u64 id;
  u64 dest;
  u32 dest_arg_num;
  u64 n_bytes;
  u32 n_str_segs;
  u32 n_int_segs;
  const SprintfStrSeg *str_segs; // points into serialization buffer
  const SprintfIntSeg *int_segs; // points into serialization buffer
  const uint8_t *dest_bytes;     // points into serialization buffer, n_bytes bytes
} SprintfInfo;

typedef struct _SscanfInfo {
  u64 id;
  u64 src;
  u32 n_items;
  u32 n_str_segs;
  u32 n_int_segs;
  const ScanfStrSeg *str_segs; // points into serialization buffer
  const ScanfIntSeg *int_segs; // points into serialization buffer
} SscanfInfo;

typedef struct _MemMemInfo {
  u64 id;
  u64 haystack;
  u64 haystack_len;
  u64 needle_len;
  u64 ret_ptr;
  const uint8_t *needle_bytes; // points into serialization buffer
} MemMemInfo;

typedef struct _FscanfInfo {
  u64 id;
  u64 stream_id;
  u64 file_offset;
  u32 n_items;
  u32 n_str_segs;
  u32 n_int_segs;
  const ScanfStrSeg *str_segs; // points into serialization buffer
  const ScanfIntSeg *int_segs; // points into serialization buffer
} FscanfInfo;

typedef struct _ScanfInfo {
  u64 id;
  u64 file_offset;
  u32 n_items;
  u32 n_str_segs;
  u32 n_int_segs;
  const ScanfStrSeg *str_segs; // points into serialization buffer
  const ScanfIntSeg *int_segs; // points into serialization buffer
} ScanfInfo;

// Struct to contain llvm analysis information for each function. When it's
// created it's given a function. For that function, it creates a PassManager
// and runs Loop Analysis and Scalar Evolution, which are then accessible until
// it is destroyed.
//
// Note that if you are going to add a new pass which is a pre-requisite of an
// existing pass, it must be added first (because of the hacks going on behind
// the scenes in order to make this work). This is why LoopInfo is added
// *before* scalar evolution
struct AnalysisInfo {
private:
  llvm::Function& F;
  llvm::Triple TargetTriple;
  llvm::TargetLibraryInfoImpl TLII;
  llvm::TargetLibraryInfo TLI;
  llvm::AssumptionCache AC;
public:
  llvm::DominatorTree DT;
  llvm::LoopInfo LI;
  llvm::ScalarEvolution SE;

  AnalysisInfo(const llvm::Function &F_in)
      // I am quite confident that none of these modify the function
      : F(const_cast<llvm::Function &>(F_in)),
        TargetTriple(F.getParent()->getTargetTriple()),
        TLII(TargetTriple),
        TLI(TLII),
        AC(F),
        DT(F),
        LI(DT),
        SE(F, TLI, AC, DT, LI) {}
};

// Functions to handle (and abort) if we see any UNKONWN messages.
// Shared by all the different message processing modules.
void *unknown__unpack(u32 &length, const uint8_t *buf);
void unknown__process(State &state, void *msg);
void unknown__free_unpacked(void *msg);

// Common unpack functions for messages with stack traces
void *malloc__unpack(u32 &Length, const uint8_t *Buf);
void *calloc__unpack(u32 &Length, const uint8_t *Buf);
void *input_fn__unpack(u32 &Length, const uint8_t *Buf);
void *strcpy__unpack(u32 &Length, const uint8_t *Buf);
void *strncpy__unpack(u32 &Length, const uint8_t *Buf);
void *strindexof__unpack(u32 &Length, const uint8_t *Buf);
void *mem_compare__unpack(u32 &Length, const uint8_t *Buf);

// Output message plus its per-byte taint mask (null for old traces).
struct OutputInfo {
  u64 id;
  u64 src;
  u64 count;
  const uint8_t *mask;
};
void *output__unpack(u32 &Length, const uint8_t *Buf);
void *sprintf__unpack(u32 &Length, const uint8_t *Buf);
void *sscanf__unpack(u32 &Length, const uint8_t *Buf);
void *memmem__unpack(u32 &Length, const uint8_t *Buf);
void *fscanf__unpack(u32 &Length, const uint8_t *Buf);
void *scanf__unpack(u32 &Length, const uint8_t *Buf);

// Function to resolve a stack frame using LLVM's symbolizer API
std::string resolveStackFrame(const char *Frame);

inline void generic__free(void *Buf) {
  free(Buf);
}

// LLVM Functions
void loadModuleInfo(State &State, uint32_t ModuleID);
llvm::Function *getFunctionFromID(State &State, uint64_t ID);
llvm::Instruction *getInstructionFromID(State &State, uint64_t ID);
llvm::Argument *getArgumentFromID(State &State, uint64_t ID);
llvm::Value *getValueFromID(State &State, uint64_t ID);
bool isInLoop(State &State, const llvm::Value *V);
// Given a memtransfer of some sort (either an intrinsic or a call)
// get a tuple of <Dest, Num>
std::tuple<llvm::Value *, llvm::Value *, llvm::Value *>
getMemtransferParameters(llvm::Instruction *I);

// A lookup function for when we use vectors as maps. According
// to the LLVM docs, if you have a situation where you do a bunch
// of inserts then a bunch of queries, using a vector of pairs
// which has been sorted (and perhaps unique-d) after all insertions
// have been done provides nice performance characteristics.
//
// The only problem is that doing queries can be a bit of a pain.
// This template aims to hide most of that complexity.
// You get back an iterator into the vector where the pair is which is to the
// end of the vector if the key cannot be found.
//
// Called a-list lookup to refer to the fact that this is a lookup
// on an association list
template <typename PairT, typename KeyT>
typename std::vector<PairT>::iterator aListLookup(std::vector<PairT> &Map, KeyT Key) {
  auto Compare = [](PairT const & x, KeyT d) { return x.first < d; };

  auto Where = std::lower_bound(Map.begin(),Map.end(), Key, Compare);
  if (Where == Map.end() || Where->first != Key) {
    return Map.end();
  }
  return Where;
}

} // __dfsan namespace

#define GET_STACK_TRACE(MsgOut, MsgIn, NumFrames, Length)                      \
  GET_STACK_TRACE_FROM(MsgOut, MsgIn + 1, NumFrames, Length);

#define GET_STACK_TRACE_FROM(MsgOut, InFrameStart, NumFrames, Length) do {     \
  MsgOut->num_frames = NumFrames;                                              \
  if (!NumFrames) {                                                            \
    MsgOut->frames = nullptr;                                                  \
    /* all done, get out */                                                    \
    break;                                                                     \
  }                                                                            \
                                                                               \
  MsgOut->frames = (const char **) (MsgOut + 1);                               \
  const StackTraceFrameLog *__FrameLogIn =                                     \
    (const StackTraceFrameLog *) (InFrameStart);                               \
  const char *__FrameIn;                                                       \
                                                                               \
  for (u32 __i = 0; __i < NumFrames; ++__i) {                                  \
    __FrameIn = (const char *)(__FrameLogIn + 1);                              \
    MsgOut->frames[__i] = __FrameIn;                                           \
                                                                               \
    Length -= sizeof(StackTraceFrameLog) + __FrameLogIn->frame_len;            \
                                                                               \
    /* next frame (maybe) */                                                   \
    __FrameLogIn =                                                             \
      (const StackTraceFrameLog *) (__FrameIn + __FrameLogIn->frame_len);      \
  }                                                                            \
} while(0)

#endif // DFSAN_PARSE_COMMON_H
