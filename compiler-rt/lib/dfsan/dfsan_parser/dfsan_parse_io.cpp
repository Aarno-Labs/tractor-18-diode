//===-- dfsan_parse_io.cpp -------------------------------------------------==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// Input file management for trace parser.
//
//===----------------------------------------------------------------------===//

#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/mman.h>

#include "dfsan_parse.h"

using namespace llvm;
using namespace __dfsan;

//===----------------------------------------------------------------------===//
// Mmap-based Input file management
//===----------------------------------------------------------------------===//
bool InputFileMMap::init(const char *fn) {
  fd = open(fn, O_RDONLY);
  if (fd == -1) {
    perror("Couldn't open input file");
    return false;
  }

  // Get file size for the mmap call
  struct stat sb;
  if (fstat(fd, &sb) == -1) {
    perror("Couldn't get file size");
    close(fd);
    fd = -1;
    return false;
  }

  buf = (unsigned char *) mmap(NULL, sb.st_size, PROT_READ, MAP_SHARED,
                               fd, 0);
  if (buf == MAP_FAILED) {
    perror("Couldn't mmap input file");
    close(fd);
    fd = -1;
    return false;
  }

  curr = buf;
  length = sb.st_size;
  end = buf + length;

  return true;
}

InputFileMMap::~InputFileMMap() {
  if (buf) {
    munmap(buf, length);
    buf = curr = end = nullptr;
    length = -1;
  }

  if (fd != -1) {
    close(fd);
    fd = -1;
  }
}

inline bool InputFileMMap::have_data() {
  assert(curr <= end);
  return (curr != end);
}

inline size_t InputFileMMap::pos() {
  return curr - buf;
}

inline void InputFileMMap::adv(size_t len) {
    curr += len;
    assert(curr <= end);
}

// Reads all messages from the passed input file. Returns true
// if all went well, false otherwise.
bool InputFileMMap::processData(State &state,
                                const MsgFuncs (&Funcs)[NUM_MESSAGE_TYPES]) {
  MsgFuncs funcs;
  NextMessage *next = nullptr;
  void *msg = nullptr;

  initializeDebugging();
  while (have_data()) {
    next = (NextMessage *) curr;

    VERBOSE_STR("MSG: pos %ld: type %u length %u thread %u count %u\n",
                pos(), next->type, next->length, next->tid, MessageCount);

    state.switchToThread(next->tid);

    adv(NEXT_MESSAGE_SZ);

    assert(next->type < NUM_MESSAGE_TYPES);
    funcs = Funcs[next->type];

    if (funcs.unpack) {
      u32 Length = next->length;
      msg = funcs.unpack(Length, curr);
      adv(next->length - Length);
    } else {
      msg = curr;
      adv(funcs.MsgLen);
    }

    funcs.process(state, msg);

    if (funcs.free)
      funcs.free(msg);

    MessageCount++;
    shouldStartDebugging(MessageCount);
    shouldStopDebugging(MessageCount);
  }

  LOG(errs() << format("Processed %d messages\n", MessageCount));

  return true;
}

//===----------------------------------------------------------------------===//
// read-based Input file management
//===----------------------------------------------------------------------===//
void InputFileRead::cleanUp() {
  if (Buf) {
    free(Buf);
    Buf = nullptr;
  }
  if (Fd != -1) {
    close(Fd);
    Fd = -1;
  }
  Left = 0;
  Curr = nullptr;
}

bool InputFileRead::doRead(unsigned char *Dest, size_t Len) {
  VERBOSE_STR("Reading %lu bytes at %p\n", Len, (void *)Dest);
  ssize_t Ret = read(Fd, Dest, Len);
  if (Ret == 0) {
    Done = true;
    return false;
  } else if(Ret == -1) {
    return false;
  }

  VERBOSE_STR("Read %ld bytes (wanted %lu)\n", Ret, Len);

  if (Ret != (ssize_t) Len) {
    Done = true;
  }
  Left += Ret;

  return true;
}

bool InputFileRead::init(const char *fn) {
  Fd = open(fn, O_RDONLY);
  if (Fd == -1) {
    perror("Couldn't open input file");
    return false;
  }

  Buf = (unsigned char *) calloc(1, BUF_SIZE);
  if (!Buf) {
    perror("Couldn't allocate input buffer");
    close(Fd);
    return false;
  }

  if (!doRead(Buf, BUF_SIZE)) {
    if (Done) errs() << format("FATAL: Input file %s is empty\n", fn);
    else perror("Couldn't read initial buffer");
    cleanUp();
    return false;
  }

  Curr = Buf;
  return true;
}

// If EOFOkay is true, a nullptr will be returned if we're out
// of data. Otherwise BAD_DATA will be returned.
//
// If something bad happens, BAD_DATA will be returned.
unsigned char* InputFileRead::gimme(size_t Len, bool EOFOkay) {
  assert(Left <= BUF_SIZE && "Read past the end of the file buffer");
  assert(Len <= BUF_SIZE && "Trying to read too much data at once");

  VERBOSE_STR("Want %lu bytes\n", Len);

  unsigned char *RetPtr;

  if (Len <= Left) {
    RetPtr = Curr;
    Curr += Len;
    Left -= Len;
    VERBOSE_STR("Have %lu bytes left in buffer\n", Left);
    return RetPtr;
  }

  if (Done) {
    assert(!Left && "FATAL: Input file is done but we have leftover data");

    VERBOSE(errs() << "No more data left to read\n");
    if (EOFOkay)
      return nullptr;
    else
      return BAD_DATA;
  }

  if (Left) {
    VERBOSE_STR("Copying %lu leftover bytes\n", Left);
    memcpy(Buf, Curr, Left);
  }
  if (!doRead(Buf + Left, BUF_SIZE - Left)) {
    if (!Done) {
      perror("Couldn't read data");
      cleanUp();
      return BAD_DATA;
    }
  }

  assert(Len <= Left && "FATAL: Not enough data left in file to fullfill request");

  Curr = Buf;

  RetPtr = Curr;
  Curr += Len;
  Left -= Len;
  VERBOSE_STR("Have %lu bytes left in buffer\n", Left);

  return RetPtr;
}

bool InputFileRead::processData(State &State,
                                const MsgFuncs (&Funcs)[NUM_MESSAGE_TYPES]) {
  MsgFuncs MsgFunc;
  NextMessage *Next = nullptr;
  void *Msg = nullptr;
  unsigned char *Buf;

  u32 Length;
  MessageType Type;

  initializeDebugging();
  do {
    Buf = gimme(NEXT_MESSAGE_SZ);
    if (Buf == BAD_DATA)
      return false;
    else if (!Buf)
      break;

    Next = (NextMessage *)Buf;
    release_assert(Next->type < NUM_MESSAGE_TYPES,
                   "Unknown message type: " << Next->type << "\n");

    // Save length and type because 'gimme' may make the Next pointer invalid
    // if it has to re-fill the buffer. We also null out Next to make sure
    // it doesn't get inadvertently misused #paranoia
    Length = Next->length;
    Type = Next->type;
    if (PrintStats) {
      TypeCounts[Type]++;
      TypeBytes[Type] += Length;
    }
    State.switchToThread(Next->tid);
    Next = nullptr;

    VERBOSE_STR("Next message of type %u length %u thread %u count %u\n", Type, Length,
                State.CurrentThreadID, MessageCount);

    MsgFunc = Funcs[Type];

    // No more 'gimme's allowed after this point as they can invalidate the
    // Buf pointer #ineedrust
    Buf = gimme(Length, false);
    if (Buf == BAD_DATA) {
      errs() << format("FATAL: Corrupted file, ran out of data reading message "
                       "of type %u and size %u\n", Next->type, Next->length);
      return false;
    }

    if (MsgFunc.unpack) {
      u32 LenBefore = Length;
      Msg = MsgFunc.unpack(Length, Buf);
      assert(Msg && "Unpack returned a nullptr");

      Buf += (LenBefore - Length);
    } else {
      Msg = Buf;
      Buf += MsgFunc.MsgLen;
      Length -= MsgFunc.MsgLen;
    }

    if (Length != 0) {
      errs() << formatv("FATAL: Unpack function for type {0} didn't consume all data, {1} "
          "bytes left\n",
          (int)Type, Length);
      exit(EXIT_FAILURE);
    }

    MsgFunc.process(State, Msg);

    if (MsgFunc.free) {
      MsgFunc.free(Msg);
    }

    MessageCount++;
    shouldStartDebugging(MessageCount);
    shouldStopDebugging(MessageCount);
  } while(true);

  LOG(errs() << format("Processed %d messages\n", MessageCount));
  if (PrintStats) {
    errs() << "\n======= MESSAGE TYPE COUNTS =======\n";
    errs() << "  Type  Count         Bytes\n";
    for (int I = 0; I < NUM_MESSAGE_TYPES; ++I) {
      if (TypeCounts[I])
        errs() << format("  %-4d  %-12lu  %-12lu\n", I, TypeCounts[I],
                         TypeBytes[I]);
    }
  }

  return true;
}
