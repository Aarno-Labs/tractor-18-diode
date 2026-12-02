//===-- dfsan_parse_common.cpp --------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Contains functions that all message processing modules can use.
//===----------------------------------------------------------------------===//
#include <stdlib.h>
#include <string.h>
#include <string>

#include "llvm/Analysis/LoopInfo.h"
#include "llvm/DebugInfo/Symbolize/Symbolize.h"
#include "llvm/DebugInfo/DIContext.h"
#include "llvm/IR/DebugInfo.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/ADT/SmallString.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Support/Path.h"

#include "dfsan_parse.h"
#include "dfsan_parse_symstate.h"

using namespace llvm;
using namespace dfsan_util;

namespace __dfsan {
//===----------------------------------------------------------------------===//
// Functions to handle (and abort) if we see any UNKONWN messages
//===----------------------------------------------------------------------===//
void *unknown__unpack(u32 &length, const uint8_t *buf) {
  errs() << "FATAL: Got UNKNOWN message\n";
  assert(0);
  return nullptr;
}

void unknown__process(State &state, void *msg) {
  errs() << "FATAL: Tried to process UNKNOWN message\n";
  assert(0);
}

void unknown__free_unpacked(void *msg) {
  errs() << "FATAL: Tried to free UNKNOWN message\n";
  assert(0);
}

//===----------------------------------------------------------------------===//
// LLVM Functions
//===----------------------------------------------------------------------===//

/// Load a module if needed:
/// - read the bytecode of the module
/// - add each instruction that has an ID to our map of IDs->instructions
/// - add any logged globals that have an ID to our map of IDs->Globals
///
/// If the module requested is different from the last module that was
/// loaded we also fire up a notification call so State subclasses can
/// do whatever they need to deal with this.
///
/// The notification is sent even if the module has already been loaded.
///
/// XXX: This should probably be a State member function
void loadModuleInfo(State &State, uint32_t ModuleID) {
  if (State.Modules.count(ModuleID)) {
    VERBOSE_IR(errs() << "\tAlready loaded module " << ModuleID << "\n");
    State.switchToModule(ModuleID);
    return;
  }
  // Parse the input LLVM IR file into a module.
  SMDiagnostic Err;
  SmallString<128> FileLoc;
  sys::path::append(FileLoc, BytecodeLocation, std::to_string(ModuleID));
  VERBOSE_IR(errs() << "loading module from " << FileLoc << "\n");
  State.Modules[ModuleID] = parseIRFile(FileLoc, Err, State.LLVMCtx);
  if (!State.Modules[ModuleID]) {
    errs() << formatv("FATAL: Failed to load module {0}: {1}\n", FileLoc, Err.getMessage());
    std::exit(EXIT_FAILURE);
  }

  VERBOSE(errs() << "got module {"
                 << State.Modules[ModuleID]->getName() << "}\n");

  // Populate the IDs->Instruction map
  for (auto &F : *State.Modules[ModuleID]) {
    for (auto I = inst_begin(F), E = inst_end(F); I != E; ++I) {
      if (uint64_t ID = getInstructionID(&*I)) {
        State.Instructions[ID] = &*I;
      }
    }
  }

  // Populate the IDs->Globals map
  for (GlobalVariable &G : State.Modules[ModuleID]->globals()) {
    if (uint64_t ID = getGlobalID(&G)) {
      State.Globals[ID] = &G;
    }
  }

  VERBOSE_IR(errs() << "Loaded Module " << ModuleID
                    << ". Sending module change notification\n");

  State.switchToModule(ModuleID);
}

Function *getFunctionFromID(State &State, uint64_t ID) {
  uint32_t ModuleID = getModuleID(ID);
  loadModuleInfo(State, ModuleID);

  uint16_t FnId = (uint16_t)((ID & ID_FNID_MASK) >> 8);
  NamedMDNode *FnIds = State.Modules[ModuleID]->getNamedMetadata("FunctionIds");
  assert(FnIds && "Failed to find FnIds???");
  assert(FnIds->getNumOperands() > FnId && "FnIds doesn't have enough entries?");

  Value *FnV = cast<ValueAsMetadata>(FnIds->getOperand(FnId)->getOperand(0))->getValue();
  return cast<Function>(FnV);
}

Instruction *getInstructionFromID(State &State, uint64_t ID) {
  uint32_t ModuleID = getModuleID(ID);
  loadModuleInfo(State, ModuleID);

  auto Entry =  State.Instructions.find(ID);
  release_assert(Entry != State.Instructions.end(),
                 "Could not find instruction from module "
                     << ModuleID << " with ID " << ID << "\n");

  VERBOSE_IR(errs() << "\tgot Instruction " << *Entry->second << " from id " << ID
                    << ". Address is " << Entry->second << "\n");
  VERBOSE({
      const Instruction *I = Entry->second;
      const DILocation *Loc = getDebugLoc(I);
      errs() << formatv("\tLocation: {0}:{1}:{2}\n",
                        getPath(Loc), getLine(Loc), getCol(Loc));
  });

  return Entry->second;
}

llvm::Argument *getArgumentFromID(State &State, uint64_t ID) {
  Function *F = getFunctionFromID(State, ID);
  uint16_t ArgNo = (uint16_t)(ID & ID_ARG_NUM_MASK);
  assert(F->arg_size() > ArgNo && "Function Doesn't have enough arguments?");
  llvm::Argument *TheArg = &*(F->arg_begin() + ArgNo);
  VERBOSE_IR(errs() << "\tFound argument " << *TheArg << " from id " << ID << "\n");
  return TheArg;
}

llvm::GlobalVariable *getGlobalFromID(State &State, uint64_t ID) {
  uint32_t ModuleID = getModuleID(ID);
  loadModuleInfo(State, ModuleID);

  auto Entry =  State.Globals.find(ID);
  release_assert(Entry != State.Globals.end(),
                 "Could not find global from module " << ModuleID << " with ID "
                                                      << ID << "\n");

  VERBOSE_IR(errs() << "\tgot Global " << *Entry->second << " from id " << ID
                    << ". Address is " << Entry->second << "\n");
  return Entry->second;
}

Value *getValueFromID(State &State, uint64_t ID) {
  IDType Type = static_cast<IDType>(ID & ID_TYPE_MASK);
  switch (Type) {
    case IDType::ID_INST:
      return getInstructionFromID(State, ID);
    case IDType::ID_ARG:
      return getArgumentFromID(State, ID);
    case IDType::ID_GLOBAL:
      return getGlobalFromID(State, ID);
    case IDType::ID_FUNCTION:
      errs() << "Function ID does not produce a value. Aborting\n";
      exit(EXIT_FAILURE);
  }

  errs() << formatv("Got ID of unknown type. ID: {0}, Type {1}\n", ID, (int)Type);
  exit(EXIT_FAILURE);
}

bool isInLoop(State &State, const llvm::Value *V) {
  require(isa<Instruction>(V), false);
  const Instruction *I = cast<Instruction>(V);
  const Function *F = I->getFunction();
  const LoopInfo &LI = State.getAnalysisInfo(F)->LI;
  return LI.getLoopFor(I->getParent());
}


// Given a memtransfer of some sort (either an intrinsic or a call)
// get a tuple of <Dest, Num, Source>
std::tuple<Value *, Value *, Value *> getMemtransferParameters(Instruction *I) {
  if(MemTransferInst *MT = dyn_cast<MemTransferInst>(I)) {
    return std::make_tuple(MT->getDest(), MT->getLength(), MT->getSource());
  }

  if (CallInst *CI = dyn_cast<CallInst>(I)) {
    Function *F = CI->getCalledFunction();
    release_assert(
        F,
        "Memtransfer on a function pointer. We don't support this case. Could "
        "be supported by logging functions when we call function pointers\n");
    release_assert(
        F->getName() == "__dfsw_wmemcpy" || F->getName() == "__dfsw_memcpy",
        "Memtransfer on non-memcpy, non-wmemcpy. We don't support this\n");
    return std::make_tuple(CI->getOperand(0), CI->getOperand(2), CI->getOperand(1));
  }

  release_assert(false, "Found non-call, non-intrinsic memtransfer: " << *I << "\n");
}

//===----------------------------------------------------------------------===//
// Functions to unpack some of our messages which all message processing
// functions will probably want.
//===----------------------------------------------------------------------===//
// Unserialize an InputFn message
// The memory for the stack trace belongs to the serialization buffer,
// if you need to do something with it beyond the __process function, make
// sure you make a copy first
void *input_fn__unpack(u32 &Length, const uint8_t *Buf) {
  const InputFn *InputFnIn = (const InputFn *) Buf;

  Length -= sizeof (InputFn);

  u32 NumFrames = InputFnIn->stack_num_frames;

  InputFnInfo *InputFnOut =
    (InputFnInfo *) malloc(sizeof(InputFnInfo) + (NumFrames * sizeof(char *)) );

  InputFnOut->id = InputFnIn->id;
  InputFnOut->size_arg_num = InputFnIn->size_arg_num;
  InputFnOut->size = InputFnIn->size;
  InputFnOut->dest_arg_num = InputFnIn->dest_arg_num;
  InputFnOut->dest_addr = InputFnIn->dest_addr;
  InputFnOut->size_label = InputFnIn->size_label;
  InputFnOut->dest_label = InputFnIn->dest_label;

  GET_STACK_TRACE(InputFnOut, InputFnIn, NumFrames, Length);

  return (void *) InputFnOut;
}

// Unserialize a Malloc message
// The memory for the stack trace belongs to the serialization buffer,
// if you need to do something with it beyond the __process function, make
// sure you make a copy first
void *malloc__unpack(u32 &Length, const uint8_t *Buf) {
  const Malloc *MallocIn = (const Malloc *) Buf;

  Length -= sizeof (Malloc);

  u32 NumFrames = MallocIn->stack_num_frames;

  MallocInfo *MallocOut =
    (MallocInfo *) malloc(sizeof(MallocInfo) + (NumFrames * sizeof(char *)) );

  MallocOut->id = MallocIn->id;
  MallocOut->size_arg_num = MallocIn->size_arg_num;
  MallocOut->size = MallocIn->size;
  MallocOut->label = MallocIn->label;
  MallocOut->address = MallocIn->address;

  GET_STACK_TRACE(MallocOut, MallocIn, NumFrames, Length);

  return (void *) MallocOut;
}

// Unserialize a Calloc message
// The memory for the stack trace belongs to the serialization buffer,
// if you need to do something with it beyond the __process function, make
// sure you make a copy first
void *calloc__unpack(u32 &Length, const uint8_t *Buf) {
  const Calloc *CallocIn = (const Calloc *) Buf;

  Length -= sizeof (Calloc);

  u32 NumFrames = CallocIn->stack_num_frames;

  CallocInfo *CallocOut =
    (CallocInfo *) malloc(sizeof(CallocInfo) + (NumFrames * sizeof(char *)) );

  CallocOut->id = CallocIn->id;
  CallocOut->size_arg_num = CallocIn->size_arg_num;
  CallocOut->nmemb_arg_num = CallocIn->nmemb_arg_num;
  CallocOut->size = CallocIn->size;
  CallocOut->nmemb = CallocIn->nmemb;
  CallocOut->address = CallocIn->address;
  CallocOut->size_label = CallocIn->size_label;
  CallocOut->nmemb_label = CallocIn->nmemb_label;

  GET_STACK_TRACE(CallocOut, CallocIn, NumFrames, Length);

  return (void *) CallocOut;
}

// Unserialize a StrCpy message
// The memory for the stack trace belongs to the serialization buffer,
// if you need to do something with it beyond the __process function, make
// sure you make a copy first
void *strcpy__unpack(u32 &Length, const uint8_t *Buf) {
  const StrCpy *StrCpyIn = (const StrCpy *) Buf;

  Length -= sizeof (StrCpy);

  u32 NumFrames = StrCpyIn->stack_num_frames;

  StrCpyInfo *StrCpyOut =
    (StrCpyInfo *) malloc(sizeof(StrCpyInfo) + (NumFrames * sizeof(char *)) );

  StrCpyOut->id = StrCpyIn->id;
  StrCpyOut->dest = StrCpyIn->dest;
  StrCpyOut->src = StrCpyIn->src;
  StrCpyOut->size = StrCpyIn->size;
  StrCpyOut->dest_arg_num = StrCpyIn->dest_arg_num;
  StrCpyOut->src_arg_num = StrCpyIn->src_arg_num;

  GET_STACK_TRACE(StrCpyOut, StrCpyIn, NumFrames, Length);

  return (void *) StrCpyOut;
}

// Unserialize a StrnCpy message
// The memory for the stack trace belongs to the serialization buffer,
// if you need to do something with it beyond the __process function, make
// sure you make a copy first
void *strncpy__unpack(u32 &Length, const uint8_t *Buf) {
  const StrnCpy *StrnCpyIn = (const StrnCpy *) Buf;

  Length -= sizeof (StrnCpy);

  u32 NumFrames = StrnCpyIn->stack_num_frames;

  StrnCpyInfo *StrnCpyOut =
    (StrnCpyInfo *) malloc(sizeof(StrnCpyInfo) + (NumFrames * sizeof(char *)) );

  StrnCpyOut->id = StrnCpyIn->id;
  StrnCpyOut->dest = StrnCpyIn->dest;
  StrnCpyOut->src = StrnCpyIn->src;
  StrnCpyOut->str_size = StrnCpyIn->str_size;
  StrnCpyOut->max_size = StrnCpyIn->max_size;
  StrnCpyOut->max_size_arg_num = StrnCpyIn->max_size_arg_num;
  StrnCpyOut->max_size_label = StrnCpyIn->max_size_label;
  StrnCpyOut->dest_arg_num = StrnCpyIn->dest_arg_num;
  StrnCpyOut->src_arg_num = StrnCpyIn->src_arg_num;

  GET_STACK_TRACE(StrnCpyOut, StrnCpyIn, NumFrames, Length);

  return (void *) StrnCpyOut;
}

// Unserialize a StrIndexOf message
// The memory for the substring belongs to the serialization buffer,
// if you need to do something with it beyond the __process function, make
// sure you make a copy first
void *strindexof__unpack(u32 &Length, const uint8_t *Buf) {
  const StrIndexOf *StrIndexOfIn = (const StrIndexOf *) Buf;

  Length -= sizeof (StrIndexOf);

  StrIndexOfInfo *StrIndexOfOut =
    (StrIndexOfInfo *) malloc(sizeof(StrIndexOfInfo) + sizeof(char*));

  StrIndexOfOut->id = StrIndexOfIn->id;
  StrIndexOfOut->str_arg_num = StrIndexOfIn->str_arg_num;
  StrIndexOfOut->str_addr = StrIndexOfIn->str_addr;
  StrIndexOfOut->str_len = StrIndexOfIn->str_len;
  StrIndexOfOut->substr_len = StrIndexOfIn->substr_len;
  StrIndexOfOut->ret_ptr = StrIndexOfIn->ret_ptr;
  StrIndexOfOut->substr = (const char *)(StrIndexOfIn + 1);

  // +1 because substr_len doesn't include the null character
  Length -= StrIndexOfIn->substr_len + 1;

  return (void *) StrIndexOfOut;
}

// Unserialize a MemCmp message.
// The byte arrays for s1 and s2 belong to the serialization buffer;
// if you need them beyond the __process function, make a copy first.
void *output__unpack(u32 &Length, const uint8_t *Buf) {
  const Output *In = (const Output *) Buf;

  Length -= sizeof(Output);

  OutputInfo *Out = (OutputInfo *) malloc(sizeof(OutputInfo));
  Out->id    = In->id;
  Out->src   = In->src;
  Out->count = In->count;
  Out->mask  = nullptr;
  if (Length >= In->count) {
    Out->mask = (const uint8_t *)(In + 1);
    Length -= In->count;
  }
  return (void *) Out;
}

void *mem_compare__unpack(u32 &Length, const uint8_t *Buf) {
  const MemCmp *In = (const MemCmp *) Buf;

  Length -= sizeof(MemCmp);

  MemCmpInfo *Out = (MemCmpInfo *) malloc(sizeof(MemCmpInfo));

  Out->id               = In->id;
  Out->s1               = In->s1;
  Out->s2               = In->s2;
  Out->n                = In->n;
  Out->bytes_read       = In->bytes_read;
  Out->case_insensitive = In->case_insensitive;
  Out->s1_bytes         = (const uint8_t *)(In + 1);
  Out->s2_bytes         = (const uint8_t *)(In + 1) + In->n;

  Length -= 2 * In->n;

  return (void *) Out;
}

void *sprintf__unpack(u32 &Length, const uint8_t *Buf) {
  const Sprintf *In = (const Sprintf *) Buf;

  Length -= sizeof(Sprintf);

  SprintfInfo *Out = (SprintfInfo *) malloc(sizeof(SprintfInfo));

  Out->id           = In->id;
  Out->dest         = In->dest;
  Out->dest_arg_num = In->dest_arg_num;
  Out->n_bytes      = In->n_bytes;
  Out->n_str_segs   = In->n_str_segs;
  Out->n_int_segs   = In->n_int_segs;

  const SprintfStrSeg *str_ptr = (const SprintfStrSeg *)(In + 1);
  Out->str_segs   = str_ptr;

  const SprintfIntSeg *int_ptr = (const SprintfIntSeg *)(str_ptr + In->n_str_segs);
  Out->int_segs   = int_ptr;

  Out->dest_bytes = (const uint8_t *)(int_ptr + In->n_int_segs);

  Length -= In->n_str_segs * sizeof(SprintfStrSeg) +
            In->n_int_segs * sizeof(SprintfIntSeg) +
            In->n_bytes;

  return (void *) Out;
}

void *sscanf__unpack(u32 &Length, const uint8_t *Buf) {
  const Sscanf *In = (const Sscanf *) Buf;

  Length -= sizeof(Sscanf);

  SscanfInfo *Out = (SscanfInfo *) malloc(sizeof(SscanfInfo));

  Out->id         = In->id;
  Out->src        = In->src;
  Out->n_items    = In->n_items;
  Out->n_str_segs = In->n_str_segs;
  Out->n_int_segs = In->n_int_segs;

  const ScanfStrSeg *str_ptr = (const ScanfStrSeg *)(In + 1);
  Out->str_segs = str_ptr;

  const ScanfIntSeg *int_ptr = (const ScanfIntSeg *)(str_ptr + In->n_str_segs);
  Out->int_segs = int_ptr;

  Length -= In->n_str_segs * sizeof(ScanfStrSeg) +
            In->n_int_segs * sizeof(ScanfIntSeg);

  return (void *) Out;
}

void *fscanf__unpack(u32 &Length, const uint8_t *Buf) {
  const Fscanf *In = (const Fscanf *) Buf;

  Length -= sizeof(Fscanf);

  FscanfInfo *Out = (FscanfInfo *) malloc(sizeof(FscanfInfo));

  Out->id          = In->id;
  Out->stream_id   = In->stream_id;
  Out->file_offset = In->file_offset;
  Out->n_items     = In->n_items;
  Out->n_str_segs  = In->n_str_segs;
  Out->n_int_segs  = In->n_int_segs;

  const ScanfStrSeg *str_ptr = (const ScanfStrSeg *)(In + 1);
  Out->str_segs = str_ptr;

  const ScanfIntSeg *int_ptr = (const ScanfIntSeg *)(str_ptr + In->n_str_segs);
  Out->int_segs = int_ptr;

  Length -= In->n_str_segs * sizeof(ScanfStrSeg) +
            In->n_int_segs * sizeof(ScanfIntSeg);

  return (void *) Out;
}

void *scanf__unpack(u32 &Length, const uint8_t *Buf) {
  const Scanf *In = (const Scanf *) Buf;

  Length -= sizeof(Scanf);

  ScanfInfo *Out = (ScanfInfo *) malloc(sizeof(ScanfInfo));

  Out->id          = In->id;
  Out->file_offset = In->file_offset;
  Out->n_items     = In->n_items;
  Out->n_str_segs  = In->n_str_segs;
  Out->n_int_segs  = In->n_int_segs;

  const ScanfStrSeg *str_ptr = (const ScanfStrSeg *)(In + 1);
  Out->str_segs = str_ptr;

  const ScanfIntSeg *int_ptr = (const ScanfIntSeg *)(str_ptr + In->n_str_segs);
  Out->int_segs = int_ptr;

  Length -= In->n_str_segs * sizeof(ScanfStrSeg) +
            In->n_int_segs * sizeof(ScanfIntSeg);

  return (void *) Out;
}

void *memmem__unpack(u32 &Length, const uint8_t *Buf) {
  const MemMem *In = (const MemMem *) Buf;

  Length -= sizeof(MemMem);

  MemMemInfo *Out = (MemMemInfo *) malloc(sizeof(MemMemInfo));

  Out->id           = In->id;
  Out->haystack     = In->haystack;
  Out->haystack_len = In->haystack_len;
  Out->needle_len   = In->needle_len;
  Out->ret_ptr      = In->ret_ptr;
  Out->needle_bytes = (const uint8_t *)(In + 1);

  Length -= In->needle_len;

  return (void *) Out;
}

std::string resolveStackFrame(const char *Frame) {
  llvm::symbolize::LLVMSymbolizer Symbolizer;

  std::string ModuleName;
  uint64_t ModuleOffset = 0;

  // Code copy/pasted and simplified from tools/llvm-symbolizer/llvm-symbolizer.cpp
  // to parse the format we use: "ModuleName+ModuleOffset"
  const char *Pos = Frame;

  int NameLength = strcspn(Pos, "+");
  ModuleName = std::string(Pos, NameLength);
  Pos += NameLength;

  // Skip over delimiter and parse module offset.
  Pos++;
  int OffsetLength = strlen(Pos);
  StringRef(Pos, OffsetLength).getAsInteger(0, ModuleOffset);

  // XXX: UndefSection only works if ModuleOffset is an absolute
  // address. See https://bugs.llvm.org/show_bug.cgi?id=40703
  // and 77fc1f6049a7414ec193c9ff8226eeb5662a5878 for when
  // that could fail.
  object::SectionedAddress ModuleAddress = {ModuleOffset,
                                            object::SectionedAddress::UndefSection};
  auto ResOrErr = Symbolizer.symbolizeCode(ModuleName, ModuleAddress);
  if (!ResOrErr) {
    // This isn't fatal so log the error and return an empty string
    logAllUnhandledErrors(ResOrErr.takeError(), errs(),
                          formatv("ERROR: Couldn't resolve stackframe {0}+{1}: ",
                                  ModuleName, ModuleOffset));
    return std::string("");
  }

  DILineInfo L = ResOrErr.get();
  return formatv("{0};{1}@{2}:{3}+{4}",
                 llvm::sys::path::filename(ModuleName),
                 L.FileName, L.Line, L.FunctionName,
                 // In python we use the offset within the function but I haven't
                 // seen that exposed in LLVM's API, so we just do the offset
                 // within the binary.
                 ModuleOffset);
}

std::string toString(const Op *TheOp, bool verbose, std::string prefix) {
  if(const LoadOp *L = dyn_cast<LoadOp>(TheOp)) {
    return formatv("LoadOp: Addr: {0}, Size: {1}", L->Addr, L->Sz);
  }

  if(const ExprOp *E = dyn_cast<ExprOp>(TheOp)) {
    if(verbose) {
      return formatv("ExprOp: Kind: {0}, Expr: {1}{2},", (int)E->getKind(), prefix,  EXPR_TO_STR(E->Expr, prefix));
    } else {
      return formatv("ExprOp: Kind {0}, Expr: <expr>", (int)E->getKind());
    }
  }

  if(const BufferOp *B = dyn_cast<BufferOp>(TheOp)) {
    if (verbose) {
      return formatv("BufferOp: Addr: {0}, Size: {1}, InstrID: {2}, Expr: {3}{4}",
                     B->Address, B->Size, B->InstrID, prefix, EXPR_TO_STR(B->Expr, prefix));
    } else {
      return formatv("BufferOp: Addr: {0}, Size: {1}, InstrID: {2}, Expr: <expr>", B->Address,
                     B->Size, B->InstrID);
    }
  }

  return formatv("<print not implemented for Op type: {0}>", (int)TheOp->getKind());
}

void dump(const FrameInfo &Frame, raw_ostream &OS, unsigned Depth, bool verbose) {
#define out(extra) OS.indent(Depth + extra)
  std::string ExprPrefix = std::string("\n").append(Depth + 8, ' ');
  if(isa<StackFrameInfo>(Frame)){
    out(0) << formatv("Stack Frame: ID: {0}\n", Frame.FrameID);
  } else if(isa<LoopFrameInfo>(Frame)) {
    out(0) << formatv("Loop Frame: ID: {0}\n", Frame.FrameID);
  }

  out(2) << "OpsMap:\n";
  for (const auto &Entry : Frame.OpsMap) {
    out(4) << "{ " << *Entry.first << " : \n";
    for (const auto &Elt : Entry.second) {
      out(6) << "{" << (int) Elt.first << " : " << toString(Elt.second, verbose, ExprPrefix) << " }\n";
    }
    out(4) << "}";
  }
  out(2) << "DepsMap:\n";
  for (const auto &Entry : Frame.DepsMap) {
    if(verbose) {
      out(4) << "{ " << *Entry.first << " : \n";
      out(8) << EXPR_TO_STR((*Entry.second), ExprPrefix);
      out(4) << "}\n";
    } else {
      out(4) << "{ " << *Entry.first << " : <expr> }\n";
    }
  }
  out(2) << "Associated Allocs:\n";
  for (const auto &Buf : Frame.AssociatedAllocs) {
      out(4) << toString(Buf.get(), verbose, ExprPrefix) << "\n";
  }
  out(2) << "LoopMap:\n";
  for (const auto &Entry : Frame.Loops) {
    out(4) << "{ Loop: "; Entry.first->getHeader()->printAsOperand(OS);
    if (!Entry.second) {
      OS << " : None }\n";
    } else if (verbose) {
      OS << " : \n";
      out(8) << EXPR_TO_STR((Entry.second->Expr), ExprPrefix);
      out(4) << "}\n";
    } else {
      OS << " : <expr> }\n";
    }
  }
  out(2) << "Instrs with loops:\n";
  for (const auto *I : Frame.InstrsWithLoopOps) {
    out(4) << *I << "\n";
  }
  if(const LoopFrameInfo *LF = dyn_cast<LoopFrameInfo>(&Frame)) {
    out(2) << "Loop: "; LOOP_NAME(LF->Loop);
    out(2) << "Previous iteration: \n";
    if(LF->LastIteration) {
      dump(*LF->LastIteration, OS, Depth + 4, verbose);
    } else {
      OS.indent(Depth + 4) << "None\n";
    }
  } else if (const StackFrameInfo *SF = dyn_cast<StackFrameInfo>(&Frame)) {
    out(2) << formatv("Function name: {0}\n", SF->Function->getName());
    out(2) << "Loop iterations:\n";
    for(const auto &LoopFrame : SF->LoopFrames) {
      dump(*LoopFrame, OS, Depth + 4, verbose);
    }
  }
#undef out
}
} // namespace __dfsan
