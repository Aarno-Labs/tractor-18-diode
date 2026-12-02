//===-- dfsan_parse_sym.h --------------------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Definitions for symbolic expressions parser module
//
//===----------------------------------------------------------------------===//
#ifndef DFSAN_PARSE_SYM_H
#define DFSAN_PARSE_SYM_H

#include <optional>
#include <stdlib.h>
#include <string>

#include <z3++.h>

#include "llvm/ADT/DenseMap.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/xxhash.h"
// For LLVM RTTI magic
#include "llvm/Support/Casting.h"
#include "llvm/IR/DebugInfo.h"

#include "dfsan/dfsan_utils/dfsan_utils.h"
#include "dfsan_parse_common.h"

namespace __dfsan {

struct MemWrite;

// Expr 'type'. Basically, we have multiple expressions in parallel,
// each of which represents a different thing. Currently:
// - base represents the normal 'base' expr, which gives the value
//   in terms of input bytes
// - memtransfer represents the expression in terms of bytes read
//   in a memtransfer. This is necessary because it allows us to
//   figure out which outputs correspond to which memtransfers
//   and to potentially reverse any transformations done to the
//   memtransfer-ed bytes
enum class ExprType : int {
  base,
  memtransfer
};

typedef std::map<ExprType, MemWrite> MemWrites;
// Type used for map representing tainted memory. Used by
// the State object holding the main memory map. Each memory
// entry has ops for multiple different taint types
typedef llvm::DenseMap<uint64_t, MemWrites> TaintedMemoryMap;

// Type used for map representing tainted memory. Used by
// LoadOps to keep track of one type of memory. Each memory
// entry has ops for exactly one taint type, because the
// loadOps themselves are typed -- if we are parsing both
// base and memtransfer taint, a given load instruction will
// potentially have two loadOps associated with it -- one
// for base expressions and one for memtransfer expressions.
typedef llvm::DenseMap<uint64_t, MemWrite> LoadMemoryMap;

const uint64_t OP_NO_ID = 0;

const std::string IndexOfPrefix = "**index_";

/* Metadata for an IndexOf expression
 *
 * We handle indexOfs in a very specialized way -- creating z3 IndexOf
 * expressions ends up being extremely slow. Instead, we create a normal
 * bitvector variable for each index expression, and then, on the python
 * side, 'solve' the indexes by using the extra metadata stored here.
 * See comfortfuzz/breaker/diode_z3formula.py:DFSanStringOverflower.
 * comfortfuzz/util/file_mutators.py
 * for exactly how we do it
 */
struct IndexOfInfo {
  // The substring being looked for
  std::string Needle;
  // The z3 expression for the address which we started looking from
  // Stored as a string because raw z3 expressions get gross and we don't
  // ever do anything with it other than dump it to json
  std::string Start;
  // The name of the string variable we are indexing into
  std::string StringVar;
  // The actual address the value was found at (or 0 if it wasn't)
  uint64_t ConcreteValue;

  IndexOfInfo() {} // Invaid struct but makes dict access sooo much nicer
  IndexOfInfo(std::string Needle, std::string Start, std::string StringVar, uint64_t ConcreteValue)
    : Needle(Needle), Start(Start), StringVar(StringVar), ConcreteValue(ConcreteValue) {};
};

/* Metadata for strings which we have indexofs (or other expressions)
 * operating on
 *
 * Indexof info relies on this information on the python side. See
 * comfortfuzz/breaker/diode_z3formula.py:DFSanStringOverflower,
 * comfortfuzz/util/file_mutators.py
 * for exactly how we do it
 */
struct StringInfo {
  // XXX: Consider merging with SinkData:TaintedData
  struct TaintedChar {
    uint64_t Offset;
    z3::expr Expr;

    TaintedChar(uint64_t Offset, z3::expr &Expr) : Offset(Offset), Expr(Expr) {
      release_assert(Expr.is_bv(), "Tained Char expression is not a bitvector?");
    }
  };

  uint64_t Address;
  uint64_t Length;
  std::vector<TaintedChar> Chars;

  StringInfo() {} // Invaid struct but makes dict access sooo much nicer
  StringInfo(uint64_t Address, uint64_t Length, std::vector<TaintedChar> &&Chars)
    : Address(Address), Length(Length), Chars(std::move(Chars)) {}
 };

// Represents a string being operated on by the program.
// Collects all the constraints that we have derived from the string
// operations performaned by the program.
struct StringExpr {
  // The ID of the first instruction to reference this string. Used to get a
  // unique-ish name for the string which is consistent across runs (unlike
  // addresses)
  uint64_t Addr;
  // XXX: Should it include the terminating null character? Make sure
  // you update containsAddr if that's the case.
  uint64_t Len;
  std::string StrVarName;

  StringExpr(uint64_t ID, uint64_t Addr, uint64_t Len,
             StringInfo::TaintedChar FirstTaintedChar)
    : Addr(Addr), Len(Len) {
      // Z3 AST id: unique among live ASTs (State never frees them), O(1).
      // A 32-bit hash can collide across iterations of one site.
      StrVarName = \
        llvm::formatv("dfsan_top_level_string_from_{0}_with_char_{1}_expr_{2}",
                      ID,
                      FirstTaintedChar.Offset,
                      FirstTaintedChar.Expr.id());
    }

  // Checks if TheAddr is within the bounds of this String
  // XXX: If we start using a RangeMap for storing StringExprs inside of
  // BufferOp this function should go away.
  bool containsAddr(uint64_t TheAddr) {
    if (TheAddr < Addr) {
      return false;
    }
    // This assumes Len doesn't include the null character
    if (TheAddr > (Addr + Len)) {
      return false;
    }
    return true;
  }
};

class Op {
public:
  /// Discriminator for LLVM-style RTTI (dyn_cast<> et al.)
  /// When editing these values, make sure to edit the relevant classof-s
  enum OpKind {
    Op_Input,
    Op_Load,
    Op_OverRead,
    Op_Expr,
    Op_Buffer,
    Op_BranchBool,
    Op_BranchSwitch,
    Op_Expr_Last
  };
private:
  const OpKind Kind;

public:
  OpKind getKind() const { return Kind; }

  // The instruction ID assigned at compile time.
  const uint64_t InstrID;

  Op(OpKind K) : Kind(K), InstrID(OP_NO_ID) {};
  Op(OpKind K, uint64_t InstrID) : Kind(K), InstrID(InstrID) {};

  // Need virtual so the destructors for children classes will
  // be called too.
  virtual ~Op() {};

  static bool classof(const Op *O) {
    // All Ops are Ops
    return true;
  }
};

class InputOp: public Op {
public:
  off64_t FileOffset;

  // Creates a symbolic expression which defines a variable with the passed
  // file offset and length encoded in its name. Used when memory
  // tainted by an input operation (fread, read, recv) gets read back.
  z3::expr getExpr(z3::context &Ctx, off64_t ExtraOffset, uint64_t Length) const {
    assert(Length);

    // XXX: For now hardcoding all variables to be little endian
    const std::string Endian = "little";

    off64_t TotalOffset = FileOffset + ExtraOffset;

    // Following the naming convention that we use in python (see
    // breaker.diode_iz3.OffsetVar.as_iz3())
    std::string Name = llvm::formatv("**value_0_{0:x}_{1:x}_{2}", TotalOffset,
                                     TotalOffset + Length - 1, Endian);
    return Ctx.bv_const(Name.c_str(), Length << 3);
  }

  InputOp(off64_t FO) : Op(Op_Input), FileOffset(FO) {};

  static bool classof(const Op *O) {
    return O->getKind() == Op_Input;
  }
};

// Represents an operation that reads from tainted memory.
// We special case loads because all they do is connect instructions
// that write values to memory with those that use those values.
class LoadOp : public Op {
public:
  uint64_t Addr;
  uint64_t Sz;  // in bytes

  // A copy of the main memory representing the contents that
  // we loaded. We need this because we do lazy resolution
  // of loads, and if the memory gets modified between when
  // the load happened and when its value is used then we
  // get in trouble.
  // The keys in the map are the offset from the base
  // address for the load (Addr above), not the absolute
  // address for each of the bytes loaded.
  //
  // Only bytes tainted in the main memory will be set in this map.
  // Untainted bytes are absent here; their concrete values come from
  // ConcreteVal below (when available).
  LoadMemoryMap Memory;

  // The concrete value that was loaded at runtime (zero-extended to 64 bits).
  // Set when the LoadOp originates from a logged Load message; nullopt when
  // created by the expression walker (lookupMemoryAt).  Used by getLoadExpr
  // to fill in untainted bytes when the load is partially tainted.
  std::optional<uint64_t> ConcreteVal;

  LoadOp(uint64_t Addr, uint64_t Sz, LoadMemoryMap &&Memory,
         std::optional<uint64_t> ConcreteVal = std::nullopt)
    : Op(Op_Load), Addr(Addr), Sz(Sz), Memory(Memory),
      ConcreteVal(ConcreteVal) {}

  static bool classof(const Op *O) {
    return (O->getKind() == Op_Load);
  };
};

class OverReadOp: public Op {
public:
  uint64_t Addr;

  // Creates a symbolic expression which defines a load from a memtransfer
  // operation. Offset is the offset into the memtransfer that this Op
  // corresponds to
  z3::expr getExpr(z3::context &Ctx, off64_t Offset, uint64_t Length) const {
    assert(Length);

    // Following the naming convention that we use in python (see
    // breaker.diode_iz3.OffsetVar.as_iz3())
    // We need some way to differentiate memtransfers, but we can't
    // use addresses, because those change each run
    std::string Name = llvm::formatv("**memtransfer_{0:x}_{1:x}", Offset,
                                     Offset + Length - 1);
    return Ctx.bv_const(Name.c_str(), Length << 3);
  }

  OverReadOp(uint64_t Addr) : Op(Op_OverRead), Addr(Addr) {};

  static bool classof(const Op *O) {
    return O->getKind() == Op_OverRead;
  }
};

// Represents an operation that has a symbolic expression associated with it.
class ExprOp: public Op {
public:
  z3::expr Expr;

  ExprOp(z3::expr Expr): Op(Op_Expr), Expr(Expr) {
    release_assert(Expr.is_bool() || Expr.is_bv(),
                   "Attempted to create non-bool, non-bv exprOp");
  };
  ExprOp(OpKind K, z3::expr Expr): Op(K), Expr(Expr) {
    release_assert(Expr.is_bool() || Expr.is_bv(),
                   "Attempted to create non-bool, non-bv exprOp");
  };
  ExprOp(OpKind K, uint64_t InstrID, z3::expr Expr)
    : Op(K, InstrID), Expr(Expr) {
      release_assert(Expr.is_bool() || Expr.is_bv(),
                     "Attempted to create non-bool, non-bv exprOp");
    };

  virtual std::string getSmt2() const {
    return dfsan_util::exprToString(Expr);
  }

  virtual std::string getNodeName() const {
    return dfsan_util::exprToNodeName(Expr);
  }

  static bool classof(const Op *O) {
    return (O->getKind() >= Op_Expr &&
            O->getKind() < Op_Expr_Last);
  }
};

// Base class for instructions representing branching points in the program. Note
// that you're not supposed to instantiate this class directly (there's no
// Op_Branch kind), instead you should use one of the child classes directly.
// Contains:
// - an expression for the value used to decide whether to take the branch or
// not (from being an ExprOp)
// - the result of that conditional (implicit, each subclass defines this to
// match the type it needs, e.g. bool, u64, etc).
// - the location for the branch instruction.
class BranchOp : public ExprOp {
public:
  // Required location information
  const llvm::DILocation *Loc;

  // Innermost loop containing the branch (LoopInfo), empty if none.  Named by
  // the dfsan id of the loop header's terminator so it is stable across runs.
  std::string Loop;
  unsigned LoopDepth = 0;
  // The block has an edge leaving the loop.
  bool LoopExiting = false;
  // Bool branch: which condition value takes that edge (-1 = not exiting or
  // both/neither successor leave the loop).
  int ExitDir = -1;
  // Switch: case values whose arm leaves the loop, and whether default does.
  std::vector<s64> ExitCases;
  bool DefaultExits = false;

  BranchOp(OpKind K, uint64_t InstrID, z3::expr Expr,
           const llvm::DILocation *Loc)
    : ExprOp(K, InstrID, Expr), Loc(Loc) {}

  static bool classof(const Op *O) {
    return (O->getKind() >= Op_BranchBool &&
            O->getKind() <= Op_BranchSwitch);
  }

  std::string getPath() const {
    return dfsan_util::getPath(Loc);
  }

  uint32_t getLine() const {
    return dfsan_util::getLine(Loc);
  }

  uint32_t getCol() const {
    return dfsan_util::getCol(Loc);
  }
};

// A typical branch, which decides where to go based on whether
// its condition is true or false.
class BoolBranchOp : public BranchOp {
public:
  bool CondValue;
  // Direction-only record: the condition carried no label (logged because
  // the runtime was asked for this id, DFSAN_OPTIONS=log_branch_ids).  Expr
  // is the constant CondValue; written as type "direction", never a
  // constraint.
  bool Untainted = false;
  // Constant-continuation hint: when this branch compares a tainted byte
  // against a byte of a constant string walked by a pointer (prefixcmp,
  // strcmp-style loops), the conjunction pinning the *following* input
  // bytes to the rest of that string.  A flipper that diverged here because
  // it set the compared byte can add this and finish the string in one run.
  std::optional<z3::expr> Continuation;

  BoolBranchOp(uint64_t InstrID, z3::expr Expr, bool CondValue,
               const llvm::DILocation *Loc)
    : BranchOp(Op_BranchBool, InstrID, Expr, Loc),
      CondValue(CondValue) {
    assert(Expr.is_bool() && "Branch expression needs to be a boolean");
  }

  static bool classof(const Op *O) {
    return O->getKind() == Op_BranchBool;
  }
};

// A special kind of branching point which corresponds to a switch
// statement.
class SwitchOp : public BranchOp {
public:
  s64 Value;
  std::vector<s64> Cases;

   SwitchOp(uint64_t InstrID, z3::expr Expr, s64 Value,
            llvm::ArrayRef<s64> CasesIn, const llvm::DILocation *Loc)
   : BranchOp(Op_BranchSwitch, InstrID, Expr, Loc),
     Value(Value), Cases(CasesIn.begin(), CasesIn.end()) {};

  static bool classof(const Op *O) {
    return O->getKind() == Op_BranchSwitch;
  }
};

class BufferOp : public ExprOp {
public:
  size_t Size;
  u64 Address;

  // Strings associated with this Buffer. We will free the
  // memory for each of the StringExprs stored in this vector
  // at destruction time.
  // XXX: Consider using a RangeMap instead.
  llvm::SmallVector<StringExpr *, 1> Strings;

  BufferOp(uint64_t InstrID, z3::expr Expr, size_t Size, u64 Address) :
    ExprOp(Op_Buffer, InstrID, Expr), Size(Size), Address(Address) { }

  virtual ~BufferOp() {
    for (StringExpr *S : Strings) {
      delete S;
    }
  }

  static bool classof(const Op *O) {
    return O->getKind() == Op_Buffer;
  }

  z3::expr getBaseAddrExpr(z3::context &Ctx) const {
    // XXX: Assuming addresses are always 64-bit
    return Ctx.bv_val((uint64_t) Address, 64);
  }

  void addString(StringExpr *S) {
    Strings.push_back(S);
  }
};

class Sink {
public:
  /// Discriminator for LLVM-style RTTI (dyn_cast<> et al.)
  /// When editing these values, make sure to edit the relevant classof-s
  enum SinkKind {
    Sink_Malloc,
    Sink_Index,
    Sink_LoopIndex,
    Sink_MemTransfer,
    Sink_Data,
    Sink_Input,
    Sink_String,
    Sink_OverRead
  };
private:
  const SinkKind Kind;

public:
  SinkKind getKind() const { return Kind; }

  // The instruction ID assigned at compile time.
  const uint64_t InstrID;

  std::vector<BranchOp *> Branches;

  // Location information (optional)
  const llvm::DILocation *Loc;

  Sink(SinkKind K, uint64_t InstrID,
       std::vector<BranchOp *> &BranchesIn,
       const llvm::DILocation *Loc)
    : Kind(K), InstrID(InstrID), Loc(Loc) {
    // Take ownership of the incoming branches vector. Caller shouldn't
    // need it anymore.
    Branches.swap(BranchesIn);
  }

  virtual ~Sink() {}

  std::string getPath() const {
    return dfsan_util::getPath(Loc);
  }

  uint32_t getLine() const {
    return dfsan_util::getLine(Loc);
  }

  uint32_t getCol() const {
    return dfsan_util::getCol(Loc);
  }

  static bool classof(const Sink *S) {
    // All Sinks are Sinks
    return true;
  }
};

// Represents a malloc as a sink. It has a symbolic expression
// for the size of the malloc.
//
// Mallocs store a stacktrace instead of the base location information.
class SinkMalloc : public Sink {
public:
  size_t Size;
  uint64_t Address;
  z3::expr Expr;

  std::vector<std::string> StackTrace;

  SinkMalloc(uint64_t InstrID, std::vector<BranchOp *> &Branches,
             const BufferOp *Buffer,
             u32 NumStackFrames, const char **StackFramesIn)
    : Sink(Sink_Malloc, InstrID, Branches, nullptr),
      Size(Buffer->Size), Address(Buffer->Address), Expr(Buffer->Expr) {
    StackTrace.reserve(NumStackFrames);
    for (u32 I = 0; I < NumStackFrames; ++I) {
      StackTrace.push_back(resolveStackFrame(StackFramesIn[I]));
    }
    // XXX: paranoia
    release_assert(Expr.is_bv(), "Sink expression is not a bitvector?");
  };

  std::string getSmt2() const {
    return dfsan_util::exprToString(Expr);
  }

  std::string getNodeName() const {
    return dfsan_util::exprToNodeName(Expr);
  }

  static bool classof(const Sink *S) {
    return S->getKind() == Sink_Malloc;
  }
};

// Represents a single memory access, like a Load or Store, which can be
// a target for analysis.
// Two symbolic expressions associated with it:
// - The access expression for the pointer
// - The size expression for the buffer that it's being accessed.
class SinkIndex : public Sink {
public:
  z3::expr AccessExpr;
  z3::expr BufferSizeExpr;
  u64 BufferAddr;
  u64 BufferSize;

  // Whether it's a read from memory or a write to memory
  bool IsWriteOp;

  // Mark whether or not the sink is in any type of loop,
  // analyzeable or no
  bool IsInLoop;
  std::string LoopAnalysisFailureReason;

  SinkIndex(uint64_t InstrID, std::vector<BranchOp *> &Branches,
            z3::expr AccessExpr, const BufferOp *Buffer, bool IsWriteOp,
            bool IsInLoop, std::string LoopAnalysisFailureReason,
            const llvm::DILocation *Loc)
      : Sink(Sink_Index, InstrID, Branches, Loc),
        AccessExpr(AccessExpr),
        BufferSizeExpr(Buffer->Expr),
        BufferAddr(Buffer->Address),
        BufferSize(Buffer->Size),
        IsWriteOp(IsWriteOp),
        IsInLoop(IsInLoop),
        LoopAnalysisFailureReason(LoopAnalysisFailureReason) {
    // XXX: paranoia
    release_assert(AccessExpr.is_bv(), "Sink expression is not a bitvector?");
    release_assert(BufferSizeExpr.is_bv(), "Sink expression is not a bitvector?");
  }

  static bool classof(const Sink *S) {
    return S->getKind() == Sink_Index;
  }
};

// XXX: This assumes that each iteration of the loop was meant to access the same
// buffer (and the buffer lookup only works if the access starts in range of the buffer)
class SinkLoopIndex : public Sink {
public:
  // AccessExpr is the expression for the index of the sink, in terms of the loops
  // it depends on. LoopMaxExprs are the number of times each loop it relies on
  // will run. Thus, the sink will access all indexes that are solutions to
  // AccessExpr when the loops are between 0 and their maximum.
  z3::expr AccessExpr;
  llvm::StringMap<z3::expr> LoopMaxExprs;
  z3::expr BufferSizeExpr;

  u64 BufferAddr;
  u64 BufferSize;

  bool IsWriteOp;

  SinkLoopIndex(uint64_t InstrID, std::vector<BranchOp *> &Branches,
                z3::expr AccessExpr,
                llvm::StringMap<z3::expr> &&LoopMaxExprs,
                const BufferOp *Buffer, bool IsWriteOp,
                const llvm::DILocation *Loc)
      : Sink(Sink_LoopIndex, InstrID, Branches, Loc),
        AccessExpr(AccessExpr),
        LoopMaxExprs(LoopMaxExprs),
        BufferSizeExpr(Buffer->Expr),
        BufferAddr(Buffer->Address),
        BufferSize(Buffer->Size),
        IsWriteOp(IsWriteOp) {
    // XXX: paranoia
    release_assert(AccessExpr.is_bv(), "Sink expression is not a bitvector?");
    release_assert(BufferSizeExpr.is_bv(), "Sink expression is not a bitvector?");
  }

  static bool classof(const Sink *S) {
    return S->getKind() == Sink_LoopIndex;
  };
};

// Represents a block memory transfer operation (like memcpy) which can become
// a target for analysis.
// The difference with SinkIndex is that we keep track of
// the amount of memory being transferred (written really) in case
// that can be manipulated by external data. SinkIndex is meant
// for only a single access with no notion of how much data is read
// or written.
class SinkMemTransfer: public Sink {
public:
  z3::expr DestExpr;
  // The concrete value for the destination address, in case
  // it's not tainted.
  uint64_t DestAddress;

  z3::expr SizeExpr;
  uint64_t TransferSize;

  z3::expr BufferSizeExpr;
  uint64_t BufferAddr;
  uint64_t BufferSize;

  SinkMemTransfer(uint64_t InstrID, std::vector<BranchOp *> &Branches,
                  z3::expr DestExpr, uint64_t DestAddress,
                  z3::expr SizeExpr, uint64_t TransferSize,
                  const BufferOp *DestBuffer, const llvm::DILocation *Loc)
    : Sink(Sink_MemTransfer, InstrID, Branches, Loc),
      DestExpr(DestExpr), DestAddress(DestAddress),
      SizeExpr(SizeExpr), TransferSize(TransferSize),
      BufferSizeExpr(DestBuffer->Expr), BufferAddr(DestBuffer->Address),
      BufferSize(DestBuffer->Size) {
    // XXX: paranoia
    release_assert(DestExpr.is_bv(), "Sink expression is not a bitvector?");
    release_assert(SizeExpr.is_bv(), "Sink expression is not a bitvector?");
    release_assert(BufferSizeExpr.is_bv(), "Sink expression is not a bitvector?");
  }

  static bool classof(const Sink *S) {
    return S->getKind() == Sink_MemTransfer;
  }
};

// Represents tainted data that flows into a SinkMemTransferOp or a
// SinkMemoryOp. This is not an ExprOp because we don't have a unique
// expression, instead we have a list of expressions (one per byte).
// The InsrID field should point to the instruction for the corresponding
// sink (i.e. memtransfer, load, store, etc). We include the dfsan label
// to we can track taint from over_reads to output functions
class SinkData: public Sink {
public:
  struct TaintedData {
    uint64_t Offset;
    z3::expr Expr;

    TaintedData(uint64_t Offset, z3::expr &Expr) : Offset(Offset), Expr(Expr) {
      // XXX: paranoia
      release_assert(Expr.is_bv(), "Sink expression is not a bitvector?");
    }
  };

  std::vector<TaintedData> Data;

  // The concrete value for the memory address where these data are
  // becoming a sink.
  uint64_t Address;

  // Total bytes of the output write this sink came from; 0 if not an output.
  uint64_t WriteSize = 0;

  // Optional stacktrace
  std::vector<std::string> StackTrace;

  SinkData(uint64_t InstrID, std::vector<BranchOp *> &Branches,
           std::vector<TaintedData> Data, uint64_t Address,
           const llvm::DILocation *Loc)
    : Sink(Sink_Data, InstrID, Branches, Loc),
      Data(std::move(Data)), Address(Address) { }

  SinkData(uint64_t InstrID, std::vector<BranchOp *> &Branches,
           std::vector<TaintedData> Data, uint64_t Address,
           u32 NumStackFrames, const char **StackFramesIn)
    : Sink(Sink_Data, InstrID, Branches, nullptr),
      Data(std::move(Data)), Address(Address) {
    StackTrace.reserve(NumStackFrames);
    for (u32 I = 0; I < NumStackFrames; ++I) {
      StackTrace.push_back(resolveStackFrame(StackFramesIn[I]));
    }
  }

  uint64_t size() const {
    return Data.size();
  }

  static bool classof(const Sink *S) {
    return S->getKind() == Sink_Data;
  }
};

class SinkInput : public Sink {
public:
  z3::expr SizeExpr;
  uint64_t Size;

  z3::expr DestExpr;
  uint64_t Dest;

  // Information about the buffer we're reading into
  z3::expr BufferSizeExpr;
  uint64_t BufferAddr;
  uint64_t BufferSize;

  std::vector<std::string> StackTrace;

  SinkInput(uint64_t InstrID, std::vector<BranchOp *> &Branches,
            z3::expr SizeExpr, uint64_t Size,
            z3::expr DestExpr, uint64_t Dest,
            const BufferOp *DestBuffer,
            u32 NumStackFrames, const char **StackFramesIn)
    : Sink(Sink_Input, InstrID, Branches, nullptr),
      SizeExpr(SizeExpr), Size(Size),
      DestExpr(DestExpr), Dest(Dest),
      BufferSizeExpr(DestBuffer->Expr), BufferAddr(DestBuffer->Address),
      BufferSize(DestBuffer->Size) {
    StackTrace.reserve(NumStackFrames);
    for (u32 I = 0; I < NumStackFrames; ++I) {
      StackTrace.push_back(resolveStackFrame(StackFramesIn[I]));
    }
    // XXX: paranoia
    release_assert(SizeExpr.is_bv(), "Sink expression is not a bitvector?");
    release_assert(DestExpr.is_bv(), "Sink expression is not a bitvector?");
    release_assert(BufferSizeExpr.is_bv(), "Sink expression is not a bitvector?");
  }

  static bool classof(const Sink *S) {
    return S->getKind() == Sink_Input;
  }
};

// Represents a string copy operation which can be targeted, either
// by manipulating the string contents or the length requested for
// the copy operation (in the case of things like strncpy)
class SinkString : public Sink {
public:

  // Represents the symbolic expressions for the length requested in the
  // string copy operation. It's None for things like strcpy which
  // don't have such an argument.
  std::optional<z3::expr> LenExpr;
  uint64_t Len;

  // XXX: May need the actual length of the string in case not all its
  // bytes are tainted.
  uint64_t Addr;

  // The expression for the exact address we are reading from
  z3::expr SrcExpr;

  // Information about the buffer we're writing the string into
  z3::expr BufferSizeExpr;
  uint64_t BufferAddr;
  uint64_t BufferSize;

  // Name of the string we are writing to
  std::string StringName;

  std::vector<std::string> StackTrace;

  SinkString(uint64_t InstrID, std::vector<BranchOp *> &Branches,
             const StringExpr *Str,
             z3::expr SrcExpr,
             std::optional<z3::expr> LenExpr, uint64_t Len,
             const BufferOp *DestBuffer,
             u32 NumStackFrames, const char **StackFramesIn)
    : Sink(Sink_String, InstrID, Branches, nullptr),
      LenExpr(LenExpr), Len(Len), Addr(Str->Addr),
      SrcExpr(SrcExpr), BufferSizeExpr(DestBuffer->Expr),
      BufferAddr(DestBuffer->Address), BufferSize(DestBuffer->Size),
      StringName(Str->StrVarName) {
    StackTrace.reserve(NumStackFrames);
    for (u32 I = 0; I < NumStackFrames; ++I) {
      StackTrace.push_back(resolveStackFrame(StackFramesIn[I]));
    }

    // XXX: Paranoia
    release_assert(BufferSizeExpr.is_bv(), "Sink expression is not a bitvector?");
  }

  static bool classof(const Sink *S) {
    return S->getKind() == Sink_String;
  }
};

// Represents a block memory transfer operation (like memcpy) which can become
// a target for analysis.
// This Sink type is dedicated toward over-reads and trying to overflow the source
// and not the destination
class SinkOverRead: public Sink {
public:
  z3::expr SrcExpr;
  uint64_t SrcAddress;

  z3::expr SizeExpr;
  uint64_t TransferSize;

  z3::expr BufferSizeExpr;
  uint64_t BufferAddr;
  uint64_t BufferSize;

  SinkOverRead(uint64_t InstrID, std::vector<BranchOp *> &Branches,
               z3::expr SrcExpr, uint64_t SrcAddress,
               z3::expr SizeExpr, uint64_t TransferSize,
               const BufferOp *SrcBuffer, const llvm::DILocation *Loc)
    : Sink(Sink_OverRead, InstrID, Branches, Loc),
      SrcExpr(SrcExpr), SrcAddress(SrcAddress),
      SizeExpr(SizeExpr), TransferSize(TransferSize),
      BufferSizeExpr(SrcBuffer->Expr), BufferAddr(SrcBuffer->Address),
      BufferSize(SrcBuffer->Size) {}

  static bool classof(const Sink *S) {
    return S->getKind() == Sink_OverRead;
  }
};

// We keep track of tainted memory with this structure. There's a map
// that associates tainted addresses with instances of this structure.
// The structure stores:
// - A pointer to an Op or InputOp object which tainted this part of memory.
// - The offset from the first byte that was tainted in this block
// of memory.
//
struct MemWrite {
  Op *SrcOp;
  uint64_t Offset;

  // Note that the default constructor produces an invalid struct
  MemWrite() : SrcOp(nullptr), Offset(0) {};
  MemWrite(Op *SrcOp, uint64_t Offset) : SrcOp(SrcOp), Offset(Offset) {
    release_assert(SrcOp, "Trying to add nullptr srcOp")
  };
  MemWrite(const MemWrite &Other) = default;
  MemWrite &operator=(const MemWrite &Other) = default;
};

} // namespace __dfsan

// formatv adapters for our custom types
namespace llvm {
  template <> struct format_provider<__dfsan::BoolBranchOp> {
    static void format(const __dfsan::BoolBranchOp &Branch,
                       raw_ostream &Stream, StringRef Style) {
      Stream << formatv("{0}:{1}:{2}: Result: {3} Expression: \n  {4}\n",
                        Branch.getPath(), Branch.getLine(), Branch.getCol(),
                        Branch.CondValue,
                        EXPR_TO_STR(Branch.Expr, "\n  "));
    }
  };
  template <> struct format_provider<__dfsan::SwitchOp> {
    static void format(const __dfsan::SwitchOp &Switch,
                       raw_ostream &Stream, StringRef Style) {
      Stream << formatv("{0}:{1}:{2}: Value: {3} Cases: {4} "
                        "Expression: \n  {5}\n",
                        Switch.getPath(), Switch.getLine(), Switch.getCol(),
                        Switch.Value,
                        make_range(Switch.Cases.begin(), Switch.Cases.end()),
                        EXPR_TO_STR(Switch.Expr, "\n  "));
    }
  };
  template <> struct format_provider<std::vector<__dfsan::BranchOp *>> {
    static void format(const std::vector<__dfsan::BranchOp *> &Branches,
                       raw_ostream &Stream, StringRef Style) {
      for (__dfsan::BranchOp *B : Branches) {
        if (__dfsan::BoolBranchOp *BB = dyn_cast<__dfsan::BoolBranchOp>(B)) {
          Stream << formatv("Branch: {0}\n", *BB);
        } else if (__dfsan::SwitchOp *SW = dyn_cast<__dfsan::SwitchOp>(B)) {
          Stream << formatv("Switch: {0}\n", *SW);
        } else {
          Stream << formatv("FATAL: Unknown BranchOp type {0}\n",
                            (int)B->getKind());
        }
      }
    }
  };
} // namespace llvm

#endif // DFSAN_PARSE_SYM_H
