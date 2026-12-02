//===-- dfsan_log.h -------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Private DFSan logging header.
//===----------------------------------------------------------------------===//

#ifndef DFSAN_LOG_H
#define DFSAN_LOG_H

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>

#include "dfsan/dfsan.h"

namespace __dfsan {

//===----------------------------------------------------------------------===//
// Custom serialization format
//
// Some experimental data showed that using an off-the-shelf serializer
// (like protobuf) has too much overhead for our use case (we serialize
// *a lot* of small messages), so we developed our own.
//
// This is a very simple, low-overhead serializer. Portability and other
// good practices have been thrown out the window in order to get our
// per-message overhead as low as possible. Please don't judge us.
//===----------------------------------------------------------------------===//

// Don't allow compilation if our message structs have holes in between. Note
// that __attribute__((__packed__)) takes care of most of this, but the extra
// paranoia doesn't hurt.
#pragma GCC diagnostic push
#pragma GCC diagnostic error "-Wpadded"

typedef enum {
  // Marker type, no message should have this
  UNKNOWN = 0,
  LOAD = 1,
  STORE = 2,
  BINARY_VAR_VAR = 3,
  RETURN = 4,
  MEM_TRANSFER = 5,
  MEM_SET = 6,
  MEM_CLEAR = 7,
  BRANCH = 8,
  SELECT = 9,
  PHI_NODE = 10,
  INPUT = 11,
  MALLOC = 12,
  CALLOC = 13,
  ALLOC = 14,
  FREE = 15,
  SWITCH = 16,
  GEP = 17,
  ARGUMENT = 18,
  FN_START = 19,
  FN_END = 20,
  LOOP_START = 21,
  DEP = 22,
  INPUT_FN = 23,
  STRCPY = 24,
  STRNCPY = 25,
  STRDUP = 26,
  STRINDEXOF = 27,
  DYN_ALLOC = 28,
  REALLOC = 29,
  OUTPUT = 30,
  FUZZ_TAINT = 31,
  SETJMP = 32,
  LONGJMP = 33,
  CTYPE = 34,
  FREAD = 35,
  FGETC = 36,
  FTELL = 37,
  MEM_COMPARE = 38,
  FEOF = 39,
  FGETS = 40,
  SPRINTF = 41,
  SSCANF = 42,
  GMTIME = 43,
  MKTIME = 44,
  MEMMEM = 45,
  FSCANF = 46,
  SCANF  = 47,
  CPP_NEW = 48,
  CPP_DELETE = 49,
  PHI_IMPLICIT = 50,
  STORE_IMPLICIT = 51,
  ARG_IMPLICIT = 52,
  FILE_WRITE = 53,
  STAT_SIZE = 54,
  FILE_DATA_WRITE = 55,
  FILE_DATA_READ = 56,
  // Marker type, no message should have this
  MESSAGE_TYPE_LAST = 57
} MessageType;

typedef struct __attribute__((__packed__)) _NextMessage {
  u32 length;
  u32 tid;
  MessageType type:8;
} NextMessage;

typedef struct __attribute__((__packed__)) _StackTraceLogFrame {
  u32 frame_len;
  // followed by frame_len chars (including the null-terminator)
} StackTraceFrameLog;

// Helper struct for messages with optional stacktraces, like
// branches and switches.
typedef struct __attribute__((__packed__)) _StackTraceInfo {
  u32 stack_num_frames;
  // followed by stack_num_frames StackTraceFrameLogs
} StackTraceInfo;

typedef struct __attribute__((__packed__)) _Load {
  u64 id;
  u64 addr;
  u64 value;  // concrete loaded value (zext to 64 bits)
  u32 label;
  u32 addr_label;
} Load;

typedef struct __attribute__((__packed__)) _Store {
  u64 id;
  u64 addr;
  u32 label;
  u32 addr_label;
} Store;

typedef struct __attribute__((__packed__)) _Binary {
  u64 id;
  u64 val1;
  u64 val2;
} Binary;

typedef struct __attribute__((__packed__)) _Return {
  u64 id;
  u64 operand;
  u32 label;
} Return;

typedef struct __attribute((__packed__)) _Argument {
  u64 id;
  u64 runtime_id;
  u64 value;
} Argument;

// Loop analysis relies on scevs, which do analysis
// as far as they can go, only stopping when they hit an
// un-scev-able instruction. Since these are not necessarily
// the instructions we have values for, we need to log the
// scev dependencies seperately, which is what these are for
//
// In an ideal world, we would either write our own scev code
// or else modify the existing scev code to take into account
// 'we know these values, try to solve in terms of them',
// but that would be HARD, so this will do for now
typedef struct __attribute((__packed__)) _Dep {
  u64 id;
  u64 value;
} Dep;

typedef struct __attribute((__packed__)) _LoopStart {
  u64 id;
} LoopStart;

typedef struct __attribute((__packed__)) _FnSpec {
  u64 id;
} FnSpec;

typedef struct __attribute__((__packed__)) _MemTransfer {
  u64 id;
  u64 dest;
  u64 src;
  // number of elements to transfer
  u64 n;
  // size of said elements
  u64 width;
  u32 dest_label;
  u32 src_label;
  u32 n_label;
  // Did we taint the data being copied? We do this
  // to see if it flows into an output function which we could
  // use to create an information leak.
  u8 is_overread_taint;
} MemTransfer;

typedef struct __attribute__((__packed__)) _MemSet {
  u64 id;
  u64 dest;
  // number of elements to transfer
  u64 n;
  // size of each element
  u64 width;
  u32 label;
  u32 dest_label;
  u32 n_label;
} MemSet;

typedef struct __attribute__((__packed__)) _MemClear {
  u64 id;
  u64 dest;
  // number of elements to transfer
  u64 n;
  // size of each element
  u64 width;
} MemClear;

typedef struct __attribute__((__packed__)) _StrCpy {
  u64 id;
  u64 dest;
  u64 src;
  u64 size;
  // The argument number for the operand which is the destination buffer
  u32 dest_arg_num;
  // The argument number for the operand which is the src buffer
  u32 src_arg_num;
  u32 stack_num_frames;
  // followed by stack_num_frames StackTraceFrameLogs
} StrCpy;

typedef struct __attribute__((__packed__)) _StrDup {
  u64 id;
  u64 src;
  u64 size;
  u64 addr;
} StrDup;

// We need both str_size and max_size because if
// str_size < max_size, the rest of the buffer up to
// max_size is zeroed
typedef struct __attribute__((__packed__)) _StrnCpy {
  u64 id;
  u64 dest;
  u64 src;
  // str_size is the return value of strlen(src). It does
  // not include the null byte
  u64 str_size;
  // max_size is the size that was passed to strncpy.
  u64 max_size;
  // The argument number for the operand which is the src buffer
  u32 src_arg_num;
  // The argument number for the operand which is the destination buffer
  u32 dest_arg_num;
  u32 max_size_arg_num;
  u32 max_size_label;
  u32 stack_num_frames;
  // followed by stack_num_frames StackTraceFrameLogs
} StrnCpy;

// Corresponds to both strchr and strstr. For the former
// substr_len will be 1. For strstr it will be strlen(needle).
// For both cases, it contains the actual substring that
// was looked for.
// We need id because the return value of this operation
// could be used by other instructions.
typedef struct __attribute__((__packed__)) _StrIndexOf {
  u64 id;
  u64 str_addr;
  u64 str_len;
  u64 substr_len;
  // The actual address returned by the indexof operation
  u64 ret_ptr;
  // The argument number for the searched string (the haystack)
  // We don't care about the contents -- just the expression for the
  // address.
  // This is opposed to the substr, whose contents we do
  // care about. Hence, we log the actual text of the substring,
  // while here we just log enough information to look up
  // the string in the IR
  u32 str_arg_num;
  // followed by substr_len + 1 characters (for the null byte)
} StrIndexOf;

typedef struct __attribute__((__packed__)) _Branch {
  u64 id;
  u32 label;
  bool cond_val;
} Branch;

typedef struct __attribute__((__packed__)) _Switch {
  u64 id;
  s64 value;
  u32 label;
} Switch;

typedef struct __attribute__((__packed__)) _Gep {
  u64 id;
  u32 num_var_ops;
  u32 label;
  // followed by num_var_ops u64 variable runtime values
} Gep;

typedef struct __attribute__((__packed__)) _Select {
  u64 id;
  u64 true_val;
  u64 false_val;
  u32 cond_label;
  u32 label;
  bool cond_val;
} Select;

typedef struct __attribute__((__packed__)) _PHINode {
  u64 id;
  u64 pred;
  u32 label;
} PHINode;

// A phi that took a constant incoming value chosen by conditional branch
// branch_id going direction cond_val (implicit flow, -dfsan-phi-implicit).
typedef struct __attribute__((__packed__)) _PhiImplicit {
  u64 id;
  u64 branch_id;
  u64 value;
  u32 label;
  bool cond_val;
} PhiImplicit;

// A constant store to a write-constant location under conditional branches
// (implicit flow, -dfsan-store-implicit).  Logged before the store, so
// old_value is the memory contents the store overwrites.  branch_ids are the
// selecting branches nearest first, 0 when unused; bit k of cond_vals is the
// direction of branch k that reaches the store.  The regular STORE message
// for the same id follows.
typedef struct __attribute__((__packed__)) _StoreImplicit {
  u64 id;            // store instruction id
  u64 addr;
  u64 value;         // new constant, zero-extended
  u64 old_value;     // memory contents before the store, zero-extended
  u64 branch_ids[4];
  u32 label;
  u8 size;           // 1, 2, 4 or 8
  u8 cond_vals;
} StoreImplicit;

// A constant call argument under conditional branches to a parameter that
// every call site passes a constant for (implicit flow, -dfsan-arg-implicit).
// Logged before the call; the callee's ARGUMENT message for arg_num carries
// the call's id as its runtime_id.  other_value is the constant the other
// call sites pass when n_other == 1.  branch_ids / cond_vals as in
// StoreImplicit.
typedef struct __attribute__((__packed__)) _ArgImplicit {
  u64 id;            // call instruction id
  u64 value;         // constant passed, zero-extended
  u64 other_value;
  u64 branch_ids[4];
  u32 label;
  u8 arg_num;
  u8 size;           // 1, 2, 4 or 8
  u8 cond_vals;
  u8 n_other;        // distinct other constants across call sites
} ArgImplicit;

typedef struct __attribute__((__packed__)) _Input {
  u64 offset;
  u64 size;
  u64 dest_addr;
  // The label that was used to taint the input data
  u32 label;
} Input;

// Describes an input function. This is separate from Input
// because that describes data that was read-in and tainted
// by the program, and this describes the function that did
// that. In particular, InputFns are used to find input
// functions that use tainted data and may be reached by
// tainted input.
typedef struct __attribute__((__packed__)) _InputFn {
  u64 id;
  u64 size;
  u64 dest_addr;
  // The label (if any) for the size and destination address.
  u32 size_label;
  u32 dest_label;
  u32 size_arg_num;
  u32 dest_arg_num;
  u32 stack_num_frames;
  // followed by stack_num_frames StackTraceFrameLogs
} InputFn;

typedef struct __attribute__((__packed__)) _DynAlloc {
  u64 id;
  u64 addr;
  u64 size;
} DynAlloc;

// Info for statically allocated buffers
typedef struct __attribute__((__packed__)) _Alloc {
  u64 id;
  u64 addr;
} Alloc;

typedef struct __attribute__((__packed__)) _Realloc {
  u64 id;
  u64 size;
  u64 ret_ptr;
  u64 old_ptr;
} Realloc;

typedef struct __attribute__((__packed__)) _Malloc {
  u64 id;
  u64 size;
  u64 address;
  u32 size_arg_num;
  u32 label;
  u32 stack_num_frames;
  // followed by stack_num_frames StackTraceFrameLogs
} Malloc;

typedef struct __attribute__((__packed__)) _Calloc {
  u64 id;
  u64 nmemb;
  u64 size;
  u64 address;
  u32 size_arg_num;
  u32 nmemb_arg_num;
  u32 nmemb_label;
  u32 size_label;
  u32 stack_num_frames;
  // followed by stack_num_frames StackTraceFrameLogs
} Calloc;

// Only logged when mallocs/callocs don't create taint, so that
// the parser can keep track of the parts of memory which are
// dynamically allocated.
typedef struct __attribute__((__packed__)) _Free {
  u64 address;
} Free;

// Message to be logged when output functions occur
// like sendto or write and the data being outputed is
// tainted.
typedef struct __attribute__((__packed__)) _Output {
  u64 id;
  u64 src;
  u64 count;
} Output;

// Message logged when our libfuzzer/oss-fuzz entry point
// (see DFSanMain.cpp) is used. See the comments in
// dfsan_log.cpp:dfsan_log_libfuzzer_entrypoint for more
// details
typedef struct __attribute__((__packed__)) _FuzzTaint {
  u64 size;
  u64 addr;
  // The label that was used to taint the data
  u32 label;
} FuzzTaint;

typedef struct __attribute((__packed__)) _JmpSpec {
  u64 env;
} JmpSpec;

typedef struct __attribute((__packed__)) _CType {
  u64  id;
  u64  mask;
} CType;

typedef struct __attribute__((__packed__)) _Fread {
  u64 id;
  u64 stream_id;
  u64 file_offset;
  u64 size;
  u64 nmemb;
  u32 nmemb_label;
} Fread;

typedef struct __attribute__((__packed__)) _Fgetc {
  u64 id;
  u64 stream_id;
  u64 file_offset;
} Fgetc;

typedef struct __attribute__((__packed__)) _Ftell {
  u64 id;
  u64 stream_id;
} Ftell;

typedef struct __attribute__((__packed__)) _MemCmp {
  u64 id;
  u64 s1;
  u64 s2;
  u64 n;          // requested comparison length
  u64 bytes_read; // actual bytes compared before a difference or end
  u8  case_insensitive; // 1 for strcasecmp/strncasecmp, 0 otherwise
  // followed by n bytes of s1, then n bytes of s2
} MemCmp;

// `feof` return value: non-zero iff the stream position is at or past EOF.
// Symbolic model: ite(file_offset >= file_size, 1, 0).
typedef struct __attribute__((__packed__)) _Feof {
  u64 id;
  u64 stream_id;
  u64 file_offset; // from ftello immediately before the call
} Feof;

// `fgets` return value: s on success, NULL at EOF.
// Symbolic model: ite(file_offset < file_size, 1, 0).
// Buffer bytes are tainted separately via dfsan_taint_input_range / INPUT msgs.
typedef struct __attribute__((__packed__)) _Fgets {
  u64 id;
  u64 stream_id;
  u64 file_offset; // from ftello immediately before the call
} Fgets;

// A segment within a sprintf output that was directly copied from a %s argument.
typedef struct __attribute__((__packed__)) _SprintfStrSeg {
  u64 src_addr;    // address of the source string argument
  u32 dest_offset; // byte offset into dest where this segment starts
  u32 len;         // length of the segment (not including null terminator)
} SprintfStrSeg;

// A segment within a sprintf output produced by a %d, %i, %x, or %X argument.
//
// Decimal model (%d/%i), byte i (0-indexed from dest_offset):
//   '0' + (|X| / 10^(num_digits-1-i)) % 10
// where |X| is the absolute value of the argument.  For negative values the
// leading '-' byte is concrete and not covered by this segment (dest_offset
// points past it, and len counts only the digit characters).
//
// Hex model (%x/%X), byte i (0-indexed from dest_offset):
//   nybble = (X / 16^(num_digits-1-i)) % 16
//   ite(nybble < 10, '0' + nybble, ('a'/'A' - 10) + nybble)
// X is treated as unsigned (the raw bit pattern); is_negative is always 0.
typedef struct __attribute__((__packed__)) _SprintfIntSeg {
  u32 dest_offset; // byte offset of first output character in dest
  u32 len;         // number of output characters (excludes leading '-' for %d)
  u32 arg_num;     // call operand index of the integer argument
  u8  is_negative; // 1 if the formatted value was negative (%d/%i only)
  u8  fmt_char;    // format specifier character: 'd', 'i', 'x', or 'X'
} SprintfIntSeg;

typedef struct __attribute__((__packed__)) _Sprintf {
  u64 id;
  u64 dest;          // destination buffer address
  u32 dest_arg_num;  // argument number for dest (0 for sprintf/snprintf)
  u64 n_bytes;       // total bytes written (return value)
  u32 n_str_segs;    // number of SprintfStrSeg entries that follow
  u32 n_int_segs;    // number of SprintfIntSeg entries that follow
  // followed by n_str_segs SprintfStrSeg structs
  // followed by n_int_segs SprintfIntSeg structs
  // followed by n_bytes actual output bytes
} Sprintf;

// A segment from a %s or %c match: bytes directly copied from the input string
// to the output buffer.
typedef struct __attribute__((__packed__)) _ScanfStrSeg {
  u32 src_offset;  // byte offset in the input string where the segment starts
  u64 dst_addr;    // address of the output buffer (char *)
  u32 len;         // number of bytes copied to the output buffer
} ScanfStrSeg;

// A segment from a %d/%i/%x/%X match: an integer parsed from input digit bytes.
//
// Decimal model (%d/%i), digit byte i (0-indexed from src_offset):
//   output = sum_i  (byte[src_offset+i] - '0') * 10^(len-1-i)
// then negated if is_negative.  The concrete sign byte '-' preceding
// src_offset is NOT covered by this model; is_negative records its presence.
//
// Hex model (%x/%X), digit byte i (0-indexed from src_offset):
//   nibble(b) = ite(b <= '9', b - '0',
//               ite(b <= 'F', b - 'A' + 10,
//                             b - 'a' + 10))
//   output = sum_i  nibble(byte[src_offset+i]) * 16^(len-1-i)
// X is treated as unsigned; is_negative is always 0.
typedef struct __attribute__((__packed__)) _ScanfIntSeg {
  u32 src_offset;  // byte offset of the first digit in input (past '-' if negative)
  u32 len;         // number of digit characters (excludes sign byte)
  u64 dst_addr;    // address of the output integer variable
  u8  write_size;  // size of the output type in bytes (1, 2, 4, or 8)
  u8  is_negative; // 1 if the parsed value was negative (%d/%i only; 0 for %x/%X)
  u8  fmt_char;    // format specifier: 'd', 'i', 'x', or 'X'
} ScanfIntSeg;

typedef struct __attribute__((__packed__)) _Sscanf {
  u64 id;
  u64 src;         // address of the input string
  u32 n_items;     // number of items successfully scanned (return value)
  u32 n_str_segs;  // number of ScanfStrSeg entries that follow
  u32 n_int_segs;  // number of ScanfIntSeg entries that follow
  // followed by n_str_segs ScanfStrSeg structs
  // followed by n_int_segs ScanfIntSeg structs
} Sscanf;

// `gmtime` return value: struct tm* with broken-down UTC time from a time_t.
// Symbolic model: tm_sec/min/hour derived from T via modular arithmetic;
// mday/mon/year/etc. written as concrete (calendar arithmetic not modelled).
typedef struct __attribute__((__packed__)) _Gmtime {
  u64 id;
  u64 timep;     // address of the const time_t* input
  u64 tm_addr;   // address of the output struct tm (returned pointer)
  s64 time_val;  // concrete *timep value
  s32 tm_sec; s32 tm_min; s32 tm_hour;
  s32 tm_mday; s32 tm_mon; s32 tm_year;
  s32 tm_wday; s32 tm_yday; s32 tm_isdst;
} Gmtime;

// `mktime` return value: time_t from struct tm input (local time).
// Symbolic model: T = S_sec + S_min*60 + S_hour*3600 + concrete_day_offset,
// where concrete_day_offset accounts for the mday/mon/year/timezone component.
typedef struct __attribute__((__packed__)) _Mktime {
  u64 id;
  u64 tm_addr;   // address of the struct tm* input
  s64 time_val;  // concrete return value
  s32 tm_sec; s32 tm_min; s32 tm_hour;
  s32 tm_mday; s32 tm_mon; s32 tm_year;
} Mktime;

// `memmem` return value: pointer to first occurrence of needle in haystack, or
// NULL. Symbolic model: ite(AllBytesMatch at found offset, ret_ptr, NULL).
typedef struct __attribute__((__packed__)) _MemMem {
  u64 id;
  u64 haystack;     // address of haystack buffer
  u64 haystack_len; // length of haystack
  u64 needle_len;   // length of needle
  u64 ret_ptr;      // runtime return value; 0 = not found
  // followed by needle_len bytes of needle content
} MemMem;

// `fscanf` reads formatted input from a FILE* stream.
// Symbolic model: identical to sscanf but input bytes come from file offsets
// (constructed as **value_0_{FilePos:x}_{FilePos:x}_little constants).
typedef struct __attribute__((__packed__)) _Fscanf {
  u64 id;
  u64 stream_id;    // FILE* cast to u64
  u64 file_offset;  // ftello() before the scan
  u32 n_items;      // items successfully scanned (return value)
  u32 n_str_segs;   // number of ScanfStrSeg entries that follow
  u32 n_int_segs;   // number of ScanfIntSeg entries that follow
  // followed by n_str_segs ScanfStrSeg structs
  // followed by n_int_segs ScanfIntSeg structs
} Fscanf;

// `scanf` reads formatted input from stdin.
// Symbolic model: identical to fscanf but always uses stdin (no stream_id).
// Input bytes are named with stdin file offsets.
typedef struct __attribute__((__packed__)) _Scanf {
  u64 id;
  u64 file_offset;  // ftello(stdin) before the scan
  u32 n_items;      // items successfully scanned (return value)
  u32 n_str_segs;   // number of ScanfStrSeg entries that follow
  u32 n_int_segs;   // number of ScanfIntSeg entries that follow
  // followed by n_str_segs ScanfStrSeg structs
  // followed by n_int_segs ScanfIntSeg structs
} Scanf;

typedef struct __attribute__((__packed__)) _CppNew {
  u64 address;
  u64 size;
} CppNew;

typedef struct __attribute__((__packed__)) _CppDelete {
  u64 address;
} CppDelete;

// A write(2)/pwrite(2) whose byte count carries taint.  The parser adds the
// count's symbolic value minus its concrete value to the size model of the
// file (dev, ino), so a later stat of that file sees a symbolic st_size.
typedef struct __attribute__((__packed__)) _FileWrite {
  u64 id;
  u64 dev;
  u64 ino;
  u64 off;         // file offset the write starts at
  u64 count;
  u64 size_before; // st_size before the write (model start when first seen)
  u32 count_label;
} FileWrite;

// A successful stat/fstat of a file whose size the parser can model: the
// taint input (stream_id != 0: st_size is that stream's file_size variable)
// or a file written with tainted counts (stream_id == 0: st_size is the
// concrete size plus the accumulated FILE_WRITE deltas).  size_addr is the
// address of buf->st_size, which the runtime labels.
typedef struct __attribute__((__packed__)) _StatSize {
  u64 id;
  u64 stream_id;
  u64 dev;
  u64 ino;
  u64 size_addr;
  u64 size;
} StatSize;

// Tainted bytes crossing a file boundary.  FILE_DATA_WRITE: `count` bytes
// at `addr` were written to file (dev, ino) at `file_off`; the parser stores
// their byte expressions under the file offset.  FILE_DATA_READ: `count`
// bytes of that file from `file_off` were read back (read, pread, mmap) to
// `addr`; the runtime re-labelled them and the parser copies the stored
// expressions to `addr`.  The input's taint survives a spool to disk.
typedef struct __attribute__((__packed__)) _FileData {
  u64 id;
  u64 dev;
  u64 ino;
  u64 file_off;
  u64 addr;
  u64 count;
} FileData;

// Done with struct packing paranoia
#pragma GCC diagnostic pop

void dfsan_taint_input_range(uptr buf, uptr length, uptr buf_offset,
                             dfsan_label label);

void dfsan_log_fread(u64 id, u64 stream_id, u64 file_offset, u64 size, u64 nmemb,
                     u32 nmemb_label);
void dfsan_log_fgetc(u64 id, u64 stream_id, u64 file_offset);
void dfsan_log_ftell(u64 id, u64 stream_id);
void dfsan_log_file_write(u64 id, u64 dev, u64 ino, u64 off, u64 count,
                          u64 size_before, u32 count_label);
void dfsan_log_stat_size(u64 id, u64 stream_id, u64 dev, u64 ino,
                         u64 size_addr, u64 size);
void dfsan_log_file_data_write(u64 id, u64 dev, u64 ino, u64 file_off,
                               u64 addr, u64 count);
void dfsan_log_file_data_read(u64 id, u64 dev, u64 ino, u64 file_off,
                              u64 addr, u64 count);
// Re-label and log bytes read back from a file that received tainted
// writes (dfsan_custom.cpp); called by the read/pread wrappers and the mmap
// interceptor.
void dfsan_relabel_file_read(int fd, u64 file_off, void *dest, uptr len);
void dfsan_log_feof(u64 id, u64 stream_id, u64 file_offset);
void dfsan_log_fgets(u64 id, u64 stream_id, u64 file_offset);

void dfsan_log_gmtime(u64 id, u64 timep, u64 tm_addr, s64 time_val,
                      s32 tm_sec, s32 tm_min, s32 tm_hour,
                      s32 tm_mday, s32 tm_mon, s32 tm_year,
                      s32 tm_wday, s32 tm_yday, s32 tm_isdst);
void dfsan_log_mktime(u64 id, u64 tm_addr, s64 time_val,
                      s32 tm_sec, s32 tm_min, s32 tm_hour,
                      s32 tm_mday, s32 tm_mon, s32 tm_year);

void dfsan_log_file_set_at_end(FILE *stream, bool at_end);
bool dfsan_log_file_is_at_end(FILE *stream);

void dfsan_log_fd_add(int fd);
void dfsan_log_fd_remove(int fd);
off64_t dfsan_log_fd_get_offset(int fd);
void dfsan_log_fd_set_offset(int fd, off64_t offset);

void *dfsan_get_safe_input_buffer(size_t len);
void dfsan_log_dump_buffer(bool exiting = false);
void dfsan_stop_logging();

} // namespace __dfsan

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_input(off64_t offset, size_t size, uptr dest, dfsan_label label);
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_input_fn(__dfsan::u64 id, __dfsan::u32 size_arg_num, size_t size,
                   __dfsan::u32 dest_arg_num, uptr dest,
                   dfsan_label size_label, dfsan_label dest_label);
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_output(__dfsan::u64 id, __dfsan::u64 src, size_t count);
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_malloc(__dfsan::u64 id, __dfsan::u32 size_arg_num, size_t size,
                 __dfsan::u64 address, dfsan_label label);
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_calloc(__dfsan::u64 id, __dfsan::u32 nmemb_arg_num,
                 __dfsan::u32 size_arg_num, size_t nmemb, size_t size,
                 __dfsan::u64 address, dfsan_label nmemb_label,
                 dfsan_label size_label);
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_realloc(__dfsan::u64 id, __dfsan::u64 size,
                  __dfsan::u64 ret_ptr, __dfsan::u64 old_ptr);
extern "C" SANITIZER_INTERFACE_ATTRIBUTE
void dfsan_log_free(__dfsan::u64 address);

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_strcpy(__dfsan::u64 id, uptr dest, __dfsan::u32 dest_arg_num,
                 uptr src, __dfsan::u32 src_arg_num, __dfsan::u64 size);

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_strdup(__dfsan::u64 id, uptr src, __dfsan::u64 size,
                 uptr addr);

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_strncpy(__dfsan::u64 id, uptr dest, __dfsan::u32 dest_arg_num,
                  uptr src, __dfsan::u32 src_arg_num, __dfsan::u64 str_size,
                  __dfsan::u64 max_size, __dfsan::u32 max_size_arg_num,
                  dfsan_label max_size_label);

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_strindexof(__dfsan::u64 id, __dfsan::u32 str_arg_num,
                     const uptr str_addr, __dfsan::u64 str_len,
                     __dfsan::u64 substr_len, const uptr ret_ptr,
                     const uptr substr);

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_memtransfer(__dfsan::u64 id, uptr dest, uptr src,
                      __dfsan::u64 n, __dfsan::u64 width,
                      dfsan_label dest_label, dfsan_label src_label,
                      dfsan_label n_label);

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_memset(__dfsan::u64 id, uptr dest,
                 __dfsan::u64 n, __dfsan::u64 width, dfsan_label label);

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_setjmp(__dfsan::u64 env);

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_longjmp(__dfsan::u64 env);

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_ctype(__dfsan::u64 id, __dfsan::u64 mask, dfsan_label char_label);

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_mem_compare(__dfsan::u64 id, uptr s1, uptr s2, __dfsan::u64 n,
                      __dfsan::u64 bytes_read, __dfsan::u8 case_insensitive);

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_sprintf(__dfsan::u64 id, uptr dest, __dfsan::u32 dest_arg_num,
                  __dfsan::u64 n_bytes,
                  const __dfsan::SprintfStrSeg *str_segs,
                  __dfsan::u32 n_str_segs,
                  const __dfsan::SprintfIntSeg *dec_segs,
                  __dfsan::u32 n_int_segs);

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_sscanf(__dfsan::u64 id, uptr src, __dfsan::u32 n_items,
                 const __dfsan::ScanfStrSeg *str_segs,
                 __dfsan::u32 n_str_segs,
                 const __dfsan::ScanfIntSeg *int_segs,
                 __dfsan::u32 n_int_segs);

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_memmem(__dfsan::u64 id, uptr haystack, __dfsan::u64 haystack_len,
                 __dfsan::u64 needle_len, uptr ret_ptr, uptr needle);

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_fscanf(__dfsan::u64 id, __dfsan::u64 stream_id,
                 __dfsan::u64 file_offset, __dfsan::u32 n_items,
                 const __dfsan::ScanfStrSeg *str_segs,
                 __dfsan::u32 n_str_segs,
                 const __dfsan::ScanfIntSeg *int_segs,
                 __dfsan::u32 n_int_segs);

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_scanf(__dfsan::u64 id, __dfsan::u64 file_offset,
                __dfsan::u32 n_items,
                const __dfsan::ScanfStrSeg *str_segs,
                __dfsan::u32 n_str_segs,
                const __dfsan::ScanfIntSeg *int_segs,
                __dfsan::u32 n_int_segs);

extern "C" SANITIZER_INTERFACE_ATTRIBUTE
void dfsan_log_cpp_new(__dfsan::u64 address, __dfsan::u64 size);
extern "C" SANITIZER_INTERFACE_ATTRIBUTE
void dfsan_log_cpp_delete(__dfsan::u64 address);

#endif  // DFSAN_LOG_H
