//===-- dfsan_parse_io.h --------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Defines I/O interface for processing the trace file
//
//===----------------------------------------------------------------------===//

#ifndef DFSAN_PARSE_IO_H
#define DFSAN_PARSE_IO_H

#define NUM_MESSAGE_TYPES MESSAGE_TYPE_LAST
#define NEXT_MESSAGE_SZ   sizeof(NextMessage)

namespace __dfsan {

// Forward declaration so we can keep State in the central header
struct State;

// the first parameter is in/out. it contains how much data is available
// in the passed buffer (2nd arg), and it should be updated to reflect how much
// was consumed. It should return a pointer to the unpacked message
// which will be passed to the process and free functions.
typedef void* (unpack_fn)(u32 &, const uint8_t *);
typedef void (process_fn)(State&, void *);
typedef void (free_fn)(void *);

struct MsgFuncs {
  unpack_fn *unpack;
  process_fn *process;
  free_fn *free;
  u32 MsgLen;               // If no unpack function is provided, this should reflect
                            // the size of a message for this type.

};

class InputFile {
public:
  InputFile() {}
  virtual ~InputFile() {}

  virtual bool init(const char *fn) = 0;
  virtual bool processData(State &State,
                           const MsgFuncs (&Funcs)[NUM_MESSAGE_TYPES]) = 0;
};

class InputFileMMap: public InputFile {
  unsigned char *buf;
  unsigned char *end;

  size_t length;
  int fd;

  inline bool have_data();
  inline size_t pos();
  inline void adv(size_t len);
public:
  // Current position in the file
  unsigned char *curr;

  InputFileMMap()
    : buf(nullptr), end(nullptr), length(-1), fd(-1), curr(nullptr) {};
  virtual ~InputFileMMap();

  bool init(const char *fn) override;
  bool processData(State &state,
                   const MsgFuncs (&Funcs)[NUM_MESSAGE_TYPES]) override;
};

#define BUF_SIZE (1U << 22)
#define BAD_DATA (unsigned char *) -1

class InputFileRead : public InputFile {
  int Fd;
  unsigned char *Buf;
  unsigned char *Curr;
  size_t Left;
  bool Done;

  bool doRead(unsigned char *Dest, size_t Len);
  unsigned char* gimme(size_t Len, bool EOFOkay = true);

  void cleanUp();

public:
  uint64_t TypeCounts[NUM_MESSAGE_TYPES] = {};
  uint64_t TypeBytes[NUM_MESSAGE_TYPES] = {};

  InputFileRead() : Fd(-1), Buf(nullptr), Curr(nullptr), Left(0), Done(false) {};
  virtual ~InputFileRead() { cleanUp(); };

  bool init(const char *fn) override;
  bool processData(State &State,
                   const MsgFuncs (&Funcs)[NUM_MESSAGE_TYPES]) override;
};

} // namespace __dfsan

#endif // DFSAN_PARSE_IO_H
