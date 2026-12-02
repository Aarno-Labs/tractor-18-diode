//===-- dfsan_log.cpp ------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// DataFlowSanitizer runtime logging.  This file defines functions which can
// be called at runtime to log operations done on tainted data. The
// instrumentation pass in
// llvm/lib/Transforms/Instrumentation/DataFlowSanitizer.cpp adds calls
// to these functions, and at runtime a trace log of the
// operations is generated and dumped to a file.
//===----------------------------------------------------------------------===//

#include "sanitizer_common/sanitizer_internal_defs.h"
#include "sanitizer_common/sanitizer_common.h"
#include "sanitizer_common/sanitizer_file.h"
#include "sanitizer_common/sanitizer_stacktrace.h"
#include "sanitizer_common/sanitizer_allocator_internal.h"
#include "sanitizer_common/sanitizer_placement_new.h"
#include "sanitizer_common/sanitizer_list.h"
#include "sanitizer_common/sanitizer_mutex.h"

#include "dfsan/dfsan.h"
#include "dfsan/dfsan_log.h"
#include "dfsan/dfsan_flags.h"

#include <assert.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace __dfsan {

// Logging buffer
#define DFSAN_LOG_BUFFER_SZ (1U << 16)

static uint8_t __dfsan_log_buffer[DFSAN_LOG_BUFFER_SZ];
static unsigned int __dfsan_log_buffer_sz;
// We use two locks to minimize contention when you have many threads, or when
// one thread is generating an expensive message (e.g. one that includes a
// stack trace):
// - A spin mutex (__dfsan_log_mutex) which threads acquire to get a pointer
// to the buffer that they can fill in. This mutex will be held too if it
// turns out that we need to flush the buffer before we can add a new
// message. Only one thread at a time can hold this lock.
// - A r/w lock (__dfsan_flux_mutex) which threads will hold as readers
// while they're filling in their message, and which the buffer flushing
// code will acquire as a writer before it writes the buffer to disk. Using
// a R/W allows many threads to build messages simultaneously, but only one
// thread is allowed to flush the buffer once all readers have gone. We use
// this lock to avoid having to hold __dfsan_log_mutex for as long as threads
// are building messages, and to prevent this scenario:
// THREAD1                  THREAD2
// __dfsan_log_mutex.lock()
// Reserve size
// __dfsan_log_mutex.unlock()
//                          __dfsan_log_mutex.lock()
//                          Not enough space, flush buffer without the
//                          message from thread1
//                          __dfsan_log_mutex.unlock()
// Write message to buffer
// that has been flushed by
// thread2
StaticSpinMutex __dfsan_log_mutex;
Mutex __dfsan_flush_mutex;

// Track the number of messages we've seen. This makes debugging
// muuuuch easier since you can have specific functions report
// the message count when they're hit and then run the parser
// with debug-from, without first having to run the parser with
// base debug
static int __dfsan_message_count = 0;

// A hack to support fork. If set to true, __dfsan_log_dump_buffer will stop
// writing to disk.
// We use a special flag because the rest of the code assumes that
// __dfsan_disable_logging is something set at program startup (as setup
// by the compilation code) and it will assert if it gets switched at run time.
static bool __dfsan_stop_logging = false;

// We keep track of offsets in sockets using a linked list of these
// structs. We don't expect to track many sockets at the same time so
// doing linear search on the linked list seems good enough(TM).
struct TrackedFD {
  TrackedFD *next;    // For IntrusiveList
  int fd;
  off64_t offset;

  TrackedFD(int fd, off64_t offset) : fd(fd), offset(offset) {}
};

IntrusiveList<TrackedFD> tracked_fds;

// We keep track of per-FILE at-end state so that ftell/ftello wrappers
// can detect when the program is measuring file size via fseek+ftell.
struct TrackedFILE {
  TrackedFILE *next;
  FILE *stream;
  bool at_end;
  TrackedFILE(FILE *s) : stream(s), at_end(false) {}
};

static IntrusiveList<TrackedFILE> tracked_files;

static TrackedFILE *get_or_create_tracked_file(FILE *stream) {
  for (TrackedFILE *t = tracked_files.front(); t; t = t->next) {
    if (t->stream == stream) return t;
  }
  void *mem = InternalAlloc(sizeof(TrackedFILE));
  TrackedFILE *t = new(mem) TrackedFILE(stream);
  tracked_files.push_front(t);
  return t;
}

void dfsan_log_file_set_at_end(FILE *stream, bool at_end) {
  TrackedFILE *t = get_or_create_tracked_file(stream);
  t->at_end = at_end;
}

bool dfsan_log_file_is_at_end(FILE *stream) {
  for (TrackedFILE *t = tracked_files.front(); t; t = t->next) {
    if (t->stream == stream) return t->at_end;
  }
  return false;
}

static void __dfsan_log_deadly_signal(int signo, void *siginfo, void *context) {
  Report("Got deadly signal, dumping current buffer\n");
  // XXX: We will probably have to be more careful in multi-threaded apps. Look
  // at what ASAN does for guidance.
  __dfsan_log_fini();
  // We cannot use Die() because it will eat the exit status that our python
  // monitor code is expecting for when a program crashes. Instead, compute
  // what the exit status should be and exit with that.
  //
  // This is probably okay (at least for now) since Die wasn't being called on
  // deadly signals anyways.
  int exitcode = 0x80 + signo;

  Report("ABORTING due to signal %d Exit value: %d\n", signo, exitcode);
  internal__exit(exitcode);
}

void __dfsan_log_init() {
  if (__dfsan_disable_logging) {
    return;
  }
  __dfsan_log_mutex.Init();
  __dfsan_log_buffer_sz = 0;

  const char *fn = flags().trace_filename;

  // CreatFile will make sure an existing file is truncated so we don't
  // append our data to a previous run. We cannot leave the file descriptor
  // open because some programs (e.g. dnsmasq) like to close all open
  // file descriptors at startup.
  fd_t fd = CreatFile(fn);
  if (fd == kInvalidFd) {
    Report("FATAL: DataFlowSanitizer: unable to open symbolic log "
           "file: %s\n", fn);
    // Don't use Die() because that will call __dfsan_log_fini() which will
    // try to dump the buffer and we may just end up in an infinite
    // loop.
    internal__exit(1);
  }
  CloseFile(fd);

  // Install signal handler so we can dump the buffer even if we crash
  // We override the default flags to handle SIGABRT and SIGILL too,
  // but you can disable this using
  // DFSAN_OPTIONS=handle_abort=0,handle_sigill=0
  InstallDeadlySignalHandlers(__dfsan_log_deadly_signal);

  tracked_fds.clear();
  tracked_files.clear();
}

void dfsan_stop_logging() {
  __dfsan_stop_logging = true;
}

// Flushes the contents of the logging buffer to disk. You *must*
// have acquired the __dfsan_log_mutex lock before calling it to
// prevent multiple threads from trying to flush the buffer at
// the same time.
// We don't want other threads starving the flushing code.
//
// It will also acquire __dfsan_flush_mutex as a writer before writing
// the buffer to disk so we know everybody is done using the logging
// buffer before we dump it to disk.
static void __dfsan_log_dump_buffer(bool exiting = false) {
  assert(!__dfsan_disable_logging && "Logging has been disabled");

  // Shouldn't dump the buffer without holding the main lock
  __dfsan_log_mutex.CheckLocked();

  // Silently discard the logging buffer and return.
  if (__dfsan_stop_logging) {
    // Since we're behaving like /dev/null, in theory it would be
    // okay if we reset the buffer size underneath a thread
    // still writing to the buffer. But it seems better to just
    // pay the hit and know we're correct.
    __dfsan_flush_mutex.Lock();
    __dfsan_log_buffer_sz = 0;
    __dfsan_flush_mutex.Unlock();
    return;
  }

  const char *fn = flags().trace_filename;

  // We need to open and close the file whenever we want to dump
  // the buffer to avoid programs closing the file descriptor behind
  // our backs (i'm looking at you dnsmasq).
  error_t local_errno = 0;
  fd_t fd = OpenFile(fn, FileAccessMode::Append);
  if (fd == kInvalidFd) {
    Report("FATAL: Couldn't open symbolic log file %s: %d\n", fn, local_errno);
    // If we're already exiting, don't call Die to prevent
    // an infnite loop
    if (exiting) {
      return;
    }
    Die();
  }

  // Make sure nobody is modifying the buffer before we write it to disk.
  __dfsan_flush_mutex.Lock();

  if (!WriteToFile(fd, __dfsan_log_buffer,
                  __dfsan_log_buffer_sz)) {
    __dfsan_flush_mutex.Unlock();
    Report("FATAL: Couldn't write symbolic log file %s\n", fn);
    // If we're already exiting, don't call Die to prevent
    // an infnite loop
    if (exiting) {
      return;
    }
    Die();
  }

  // This doesn't necessarily need to be done with the writer lock
  // held since we also have __dfsan_log_mutex which controls access to this
  // variable , but let's be paranoid.
  __dfsan_log_buffer_sz = 0;

  __dfsan_flush_mutex.Unlock();

  CloseFile(fd);
}

// Wrapper for __dfsan_log_dump_buffer for code external to us and to avoid
// having to put the lock/unlock code everywhere else.
void dfsan_log_dump_buffer(bool exiting) {
  __dfsan_log_mutex.Lock();
  __dfsan_log_dump_buffer(exiting);
  __dfsan_log_mutex.Unlock();
}

// This can be called from a signal handler so make sure you do the bare
// minimum, or split things up.
void __dfsan_log_fini() {
  if (__dfsan_disable_logging || flags().dont_generate_taint) {
    assert(tracked_fds.empty() &&
           "Tracking file descriptors with logging disabled");
    return;
  }

  dfsan_log_dump_buffer(true);

  while (!tracked_fds.empty()) {
    TrackedFD *t = tracked_fds.front();
    tracked_fds.pop_front();
    InternalFree(t);
  }

  while (!tracked_files.empty()) {
    TrackedFILE *t = tracked_files.front();
    tracked_files.pop_front();
    InternalFree(t);
  }
}

// Taints the passed bytes in memory with the passed label.
// Also logs an 'Input' message about the data being tainted.
void dfsan_taint_input_range(uptr buf, uptr length, uptr buf_offset,
                             dfsan_label label) {
  // Taint all the data.
  dfsan_set_label(label, (void *) buf, length);

  dfsan_log_input(buf_offset, length, buf, label);
}

// Adds the passed file descriptor to the list of file descriptors
// we're tracking. Only those file descriptors in this list will
// generate taint on reads (read, recv, recvmsg, etc).
void dfsan_log_fd_add(int fd) {
  // Courtesy of sanitizer_placement_new.h
  void *mem = InternalAlloc(sizeof(TrackedFD));
  TrackedFD *t = new(mem) TrackedFD(fd, 0);

  // For now we keep the list unordered. If we start getting many
  // file descriptors active at a time it may be worth ordering it
  // at insertion time.
  //
  // We push at the front thinking that the most recent added fd
  // will be accessed more often than the other ones
  // #random-heuristics
  tracked_fds.push_front(t);
}

// Remove the passed file descriptor from the tracked list. This requires
// quite a bit of manual work
void dfsan_log_fd_remove(int fd) {
  TrackedFD *prev = nullptr;
  TrackedFD *to_remove = tracked_fds.front();

  while (to_remove) {
    if (to_remove->fd == fd) {
      break;
    }
    prev = to_remove;
    to_remove = to_remove->next;
  }

  // That fd is not tracked
  if (!to_remove) {
    return;
  }

  if (prev) {
    tracked_fds.extract(prev, to_remove);
  } else {
    tracked_fds.pop_front();
  }

  InternalFree(to_remove);
}

// Gets the current offset for the passed file descriptor. If the
// file descriptor is not tracked, -1 is returned.
off64_t dfsan_log_fd_get_offset(int fd) {
  for (const TrackedFD &tracked_fd : tracked_fds) {
    if (tracked_fd.fd == fd) {
      return tracked_fd.offset;
    }
  }
  return -1;
}

// Sets the passed offset as the offset for the passed file descriptor.
void dfsan_log_fd_set_offset(int fd, off64_t offset) {
  for (TrackedFD &tracked_fd : tracked_fds) {
    if (tracked_fd.fd == fd) {
      tracked_fd.offset = offset;
      return;
    }
  }
}

// Create a safe buffer to read data into. We do this to avoid
// buffer overflow errors from messing up the instrumentation before
// we've had a chance to log information about the input function.
// We limit how much we malloc to avoid doing crazy things at runtime.
// Need to handle 3 situations:
// - Size is within what we currently expect normal applications to ask of
// recv. In this case we use the passed size for our safe buffer.
// - Size is larger than what we currently expect normal applications
// to ask of recv but still legit looking (we consider this to be < 2G).
// In this case we abort the application to avoid truncating its input.
// - Size is non-legit (>2G) and we simply ignore it and instead read
// our max safe size (after printing a warning).
// XXX: Perhaps we should add a runtime flag to inform us that we
// may do unsafe recv which could simplify this dance.
void *dfsan_get_safe_input_buffer(size_t len) {
  const size_t max_io_request_size = 1UL << 31;
  const size_t max_io_safe_buffer_size = 1UL << 16;

  size_t safe_buffer_size = 0;

  if (len > max_io_request_size) {
    Report("WARNING: Request to recv a large amount of data %llu, "
           "only reading %llu\n", len, max_io_safe_buffer_size);
    safe_buffer_size = max_io_safe_buffer_size;
  } else if (len > max_io_safe_buffer_size) {
    // If you hit this, feel free to increase the max safe
    // buffer size, although keep in mind that may affect all
    // apps. You could also add a runtime flag to determine
    // that max size.
    Report("FATAL: Tried to recv legit-looking size %llu, "
           "but our safe buffer only goes up to %llu bytes\n",
           len, max_io_safe_buffer_size);
    return nullptr;
  } else {
    safe_buffer_size = len;
  }

  void *safe_buffer = malloc(safe_buffer_size);
  if (!safe_buffer) {
    Report("FATAL: Couldn't allocate %llu bytes for safe recv buffer\n",
           safe_buffer_size);
    return nullptr;
  }

  return safe_buffer;
}

// Call to get a variable of type Type called msg_var that you can fill with
// your message's content.
//
// It takes care of doing all the locking and state protection:
// - First, block all signals to prevent interruptions (i.e. from SIGTERM or
// SIGINT) during message construction to be async-signal-safe.
// - __dfsan_log_mutex is acquired to check if we have enough space in the
// buffer, and if not to dump the buffer to disk.
// - Once that's done, we reserve the space we need in the buffer and then
// acquire __dfsan-flush_mutex as a reader to make sure another thread doesn't
// come behind us and flushes the buffer while we're writing to it.
// - Finally, we unlock __dfsan_log_mutex so other threads can start building
// their own messages and restore thread's original signal mask.
//
// The order in which the locks are acquired and where they're acquired is
// important. For example, acquiring the reader lock first would lead to
// a deadlock if another thread acquires the reader lock too and we
// have to flush the buffer.
//
// Don't forget to call PACK_MSG_END when you're done filling things in.
#define PACK_MSG_START(Type, TYPE_ID, msg_var, extra)                          \
  sigset_t __saved_sigmask;                                                    \
  sigset_t __block_all;                                                        \
  sigfillset(&__block_all);                                                    \
  int __sigmask_result = pthread_sigmask(SIG_BLOCK, &__block_all,              \
                                         &__saved_sigmask);                    \
  if (__sigmask_result != 0) {                                                 \
    Die();                                                                     \
  }                                                                            \
                                                                               \
  size_t __total = sizeof(NextMessage) + sizeof(Type) + extra;                 \
                                                                               \
  __dfsan_log_mutex.Lock();                                                    \
  __dfsan_message_count++;                                                     \
                                                                               \
  if (__dfsan_log_buffer_sz + __total > DFSAN_LOG_BUFFER_SZ) {                 \
    __dfsan_log_dump_buffer();                                                 \
  }                                                                            \
  uint8_t *__curr = __dfsan_log_buffer + __dfsan_log_buffer_sz;                \
  __dfsan_log_buffer_sz += __total;                                            \
                                                                               \
  __dfsan_flush_mutex.ReadLock();                                              \
  __dfsan_log_mutex.Unlock();                                                  \
                                                                               \
  NextMessage *__next = (NextMessage *) __curr;                                \
  __next->type = TYPE_ID;                                                      \
  __next->length = sizeof(Type) + extra;                                       \
  __next->tid = GetTid();                                                      \
                                                                               \
  Type *msg_var = (Type *) (__next + 1);

// Call this when it's safe to flush the buffer if needed. It unlocks the
// flush read/write lock and unblocks thread's signals
#define PACK_MSG_END()                                                         \
  __dfsan_flush_mutex.ReadUnlock();                                            \
  __sigmask_result = pthread_sigmask(SIG_SETMASK, &__saved_sigmask, nullptr);  \
  if (__sigmask_result != 0) {                                                 \
    Die();                                                                     \
  }

// Macros to get and pack stacktraces.
// Need them as macros so that they doesn't show up in the
// stacktrace itself.
// Asks for the module and the offset within it. This is enough
// information to do full stacktrace resolution offline.
// See https://llvm.org/docs/CommandGuide/llvm-symbolizer.html
#define DFSAN_GET_STACK_TRACE(frames, frame_lens, alloced_frames,              \
                              frame_count, stack_size)                         \
  /* Get stack trace. The top function will be our caller */                   \
  GET_CALLER_PC_BP_SP;                                                         \
  (void)sp;                     /* avoid unused variable warning */            \
                                                                               \
  BufferedStackTrace __stack;                                                  \
  __stack.Unwind(kStackTraceMax, pc, bp, nullptr, 0, 0,                        \
                 common_flags()->fast_unwind_on_fatal);                        \
                                                                               \
  const u32 __max_frame_len = 1024;                                            \
  alloced_frames = __stack.size;                                               \
                                                                               \
  frames = (char **) InternalAlloc(alloced_frames * sizeof(char *));           \
  for (u32 __i = 0; __i < alloced_frames; ++__i) {                             \
    frames[__i] = (char *) InternalAlloc(__max_frame_len);                     \
  }                                                                            \
  frame_lens = (u32 *) InternalAlloc(alloced_frames * sizeof(u32));            \
                                                                               \
  const char *__format = "%m+%o";                                              \
  frame_count = __stack.PrintToBufs(frames, frame_lens, alloced_frames,        \
                                  __max_frame_len, __format);                  \
                                                                               \
  /* Compute size of the stacktrace. */                                        \
  stack_size = sizeof(StackTraceFrameLog) * frame_count;                       \
  for (u32 __i = 0; __i < frame_count; ++__i) {                                \
    /* +1 for null char at the end */                                          \
    stack_size += frame_lens[__i] + 1;                                         \
  }

#define DFSAN_PACK_STACK_TRACE(msg, frames, frame_lens, frame_count) do {      \
  /* dummy var that hopefully will be optimized out */                         \
  uint8_t *__dummy_end;                                                        \
  DFSAN_PACK_STACK_TRACE_AT(msg + 1, frames, frame_lens, frame_count,          \
                            __dummy_end);                                      \
  (void)__dummy_end;      /* so the compiler doesn't complain */               \
} while (0)

// Packs the stack trace at the passed pointer. end will reflect
// the end of the packed stack trace.
#define DFSAN_PACK_STACK_TRACE_AT(start, frames, frame_lens, frame_count,      \
                                  end)                                         \
  StackTraceFrameLog *__frame = (StackTraceFrameLog *) (start);                \
  uint8_t *__frame_buf;                                                        \
                                                                               \
  for (u32 __i = 0; __i < frame_count; __i++) {                                \
    /* +1 for the terminating null character */                                \
    u32 len = frame_lens[__i] + 1;                                             \
    __frame->frame_len = len;                                                  \
    __frame_buf = (uint8_t *) (__frame + 1);                                   \
                                                                               \
    internal_memcpy(__frame_buf, frames[__i], len);                            \
                                                                               \
    __frame = (StackTraceFrameLog *) (__frame_buf + len);                      \
  }                                                                            \
  end = (uint8_t *)__frame;

#define DFSAN_FREE_STACK_FRAME(frames, frame_lens, alloced_frames)             \
  if (frames) {                                                                \
    InternalFree(frame_lens);                                                  \
    for (u32 __i = 0; __i < alloced_frames; ++__i) {                           \
      InternalFree(frames[__i]);                                               \
    }                                                                          \
    InternalFree(frames);                                                      \
  }

// Logging functions

// ALLOCA
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_alloc(u64 id, uptr addr) {
  PACK_MSG_START(Alloc, ALLOC, alloc, 0);
  alloc->id = id;
  alloc->addr = addr;
  PACK_MSG_END();
}

// DYNAMIC ALLOCA
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_dyn_alloc(u64 id, uptr addr, u64 size) {
  PACK_MSG_START(DynAlloc, DYN_ALLOC, alloc, 0);
  alloc->id = id;
  alloc->addr = addr;
  alloc->size = size;
  PACK_MSG_END();
}

// LOAD
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_load(u64 id, uptr addr, u64 value, dfsan_label label,
                    dfsan_label addr_label) {
  if (!label && !addr_label) {
    return;
  }

  PACK_MSG_START(Load, LOAD, load, 0);

  load->id = id;
  load->addr = addr;
  load->value = value;
  load->label = label;
  load->addr_label = addr_label;

  PACK_MSG_END();
}

// STORE
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_store(u64 id, uptr dest, dfsan_label label,
                     dfsan_label addr_label) {
  if (!label && !addr_label) {
    return;
  }

  PACK_MSG_START(Store, STORE, store, 0);

  store->id = id;
  store->addr = dest;
  store->label = label;
  store->addr_label = addr_label;

  PACK_MSG_END();
}

// BINARY OPS
// We could only log the untainted value, but I think figuring it out
// would be slower than just logging both, so we don't
// This is also used for cmps, since they are both binary operations
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_binary_or_cmp(u64 id, u64 val1, u64 val2, dfsan_label label) {
  if (!label) {
    return;
  }

  PACK_MSG_START(Binary, BINARY_VAR_VAR, binary, 0);
  binary->id = id;
  binary->val1 = val1;
  binary->val2 = val2;

  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_return(u64 id, u64 operand, dfsan_label label) {
  if (!label) {
    return;
  }
  PACK_MSG_START(Return, RETURN, ret, 0);
  ret->id = id;
  ret->operand = operand;
  ret->label = label;

  PACK_MSG_END();
}

// MEM_TRANSFER
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_memtransfer(u64 id, uptr dest, uptr src, u64 n, u64 width,
                      dfsan_label dest_label, dfsan_label src_label,
                      dfsan_label n_label) {
  // Apply taint to the copied data if the memtransfer parameters are tainted.
  // This way we can track the copied data to see if it flows into an output
  // function, which might lead to a buffer over read and an information leak.
  u8 is_overread_taint = 0;
  if (flags().should_taint_overreads) {
    if (n_label || src_label) {
      dfsan_label label = 1;
      dfsan_set_label(label, (void *) dest, n*width);
      is_overread_taint = 1;
    }
  }
  PACK_MSG_START(MemTransfer, MEM_TRANSFER, mem, 0);
  mem->id = id;
  mem->dest = dest;
  mem->src = src;
  mem->n = n;
  mem->width = width;
  mem->dest_label = dest_label;
  mem->src_label = src_label;
  mem->n_label = n_label;
  mem->is_overread_taint = is_overread_taint;
  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_strcpy(u64 id, uptr dest, u32 dest_arg_num, uptr src,
                 u32 src_arg_num, u64 size) {
  size_t stack_size;
  u32 alloced_frames;
  u32 frame_count;
  u32 *frame_lens;
  char **frames;

  DFSAN_GET_STACK_TRACE(frames, frame_lens, alloced_frames,
                        frame_count, stack_size);

  PACK_MSG_START(StrCpy, STRCPY, cpy, stack_size);
  cpy->id = id;
  cpy->dest = dest;
  cpy->src = src;
  cpy->size = size;
  cpy->dest_arg_num = dest_arg_num;
  cpy->src_arg_num = src_arg_num;
  cpy->stack_num_frames = frame_count;

  DFSAN_PACK_STACK_TRACE(cpy, frames, frame_lens, frame_count);

  PACK_MSG_END();

  DFSAN_FREE_STACK_FRAME(frames, frame_lens, alloced_frames);
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_strdup(u64 id, uptr src, u64 size, uptr addr) {
  PACK_MSG_START(StrDup, STRDUP, dup, 0);
  dup->id = id;
  dup->src = src;
  dup->size = size;
  dup->addr = addr;
  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_strncpy(u64 id, uptr dest, u32 dest_arg_num, uptr src,
                  u32 src_arg_num, u64 str_size, u64 max_size,
                  u32 max_size_arg_num, dfsan_label max_size_label) {
  size_t stack_size;
  u32 alloced_frames;
  u32 frame_count;
  u32 *frame_lens;
  char **frames;

  DFSAN_GET_STACK_TRACE(frames, frame_lens, alloced_frames,
                        frame_count, stack_size);

  PACK_MSG_START(StrnCpy, STRNCPY, cpy, stack_size);
  cpy->id = id;
  cpy->dest = dest;
  cpy->src = src;
  cpy->str_size = str_size;
  cpy->max_size = max_size;
  cpy->src_arg_num = src_arg_num;
  cpy->dest_arg_num = dest_arg_num;
  cpy->max_size_arg_num = max_size_arg_num;
  cpy->max_size_label = max_size_label;
  cpy->stack_num_frames = frame_count;

  DFSAN_PACK_STACK_TRACE(cpy, frames, frame_lens, frame_count);

  PACK_MSG_END();

  DFSAN_FREE_STACK_FRAME(frames, frame_lens, alloced_frames);
}

// Don't assume substr is null-terminated (it may just be the address of
// a character). Use substr_len instead.
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_strindexof(u64 id, u32 str_arg_num,
                     const uptr str_addr, u64 str_len, u64 substr_len,
                     const uptr ret_ptr, const uptr substr) {
  // +1 for null byte
  PACK_MSG_START(StrIndexOf, STRINDEXOF, str_indexof, substr_len + 1);

  str_indexof->id = id;
  str_indexof->str_addr = str_addr;
  str_indexof->str_len = str_len;
  str_indexof->substr_len = substr_len;
  str_indexof->ret_ptr = ret_ptr;
  str_indexof->str_arg_num = str_arg_num;

  char *substr_dest = (char *) (str_indexof + 1);
  internal_memcpy(substr_dest, (const void *) substr, substr_len);
  substr_dest[substr_len] = 0;

  PACK_MSG_END();
}

// MEM_SET & MEM_CLEAR
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_memset(u64 id, uptr dest,
                 u64 n, u64 width, dfsan_label label) {
  if (label) {
    PACK_MSG_START(MemSet, MEM_SET, mem, 0);

    mem->id = id;
    mem->dest = dest;
    mem->n = n;
    mem->width = width;
    mem->label = label;

    PACK_MSG_END();
  } else {
    PACK_MSG_START(MemClear, MEM_CLEAR, mem, 0);

    mem->id = id;
    mem->dest = dest;
    mem->n = n;
    mem->width = width;

    PACK_MSG_END();
  }
}

// Log the runtime value of an argument of a function. There are two reasons
// we need to do this:
// 1.) Function Scoping: before scoping, we would just skip over arguments.
// However, since we need to know what function everything belongs to, we need
// to know when we are loading from an argument vs, say, skipping over a phi
// node
// 2.) Hole filling: Since we don't log many IDs, we actually look at the
// IR to fill in a lot of our expression. Since arguments appear in the IR, we
// need to log their runtime values to be able to move past them
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_argument(u64 id, u64 runtime_id, u64 value, dfsan_label label) {
  PACK_MSG_START(__dfsan::Argument, ARGUMENT, arg, 0);
  arg->id = id;
  arg->runtime_id = runtime_id;
  arg->value = value;

  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_dep(u64 id, u64 value, dfsan_label label) {
  // If the value is tainted, we have it another way and we don't
  // need to log a dep here
  if (label) {
    return;
  }

  PACK_MSG_START(__dfsan::Dep, DEP, dep, 0);
  dep->id = id;
  dep->value = value;

  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_loop_start(u64 id) {
  PACK_MSG_START(__dfsan::LoopStart, LOOP_START, loop, 0);
  loop->id = id;
  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_fn_start(u64 id) {
  PACK_MSG_START(FnSpec, FN_START, fn, 0);
  fn->id = id;
  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_fn_end(u64 id) {
  PACK_MSG_START(FnSpec, FN_END, fn, 0);
  fn->id = id;
  PACK_MSG_END();
}

// Branch ids named by DFSAN_OPTIONS=log_branch_ids=... (see dfsan_flags.inc):
// their direction is logged even with a zero label.
static const int kMaxLogBranchIds = 64;
static u64 __log_branch_ids[kMaxLogBranchIds];
static int __log_branch_ids_n = -1;

static void init_log_branch_ids() {
  __log_branch_ids_n = 0;
  const char *s = flags().log_branch_ids;
  if (!s)
    return;
  while (*s && __log_branch_ids_n < kMaxLogBranchIds) {
    while (*s == ',' || *s == ' ')
      s++;
    if (*s < '0' || *s > '9')
      break;
    u64 v = 0;
    while (*s >= '0' && *s <= '9') {
      v = v * 10 + (u64)(*s - '0');
      s++;
    }
    __log_branch_ids[__log_branch_ids_n++] = v;
  }
}

static bool log_branch_id_wanted(u64 id) {
  if (__log_branch_ids_n < 0)
    init_log_branch_ids();
  for (int i = 0; i < __log_branch_ids_n; i++)
    if (__log_branch_ids[i] == id)
      return true;
  return false;
}

// BRANCH
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_branch(u64 id, bool cond_val, dfsan_label label) {
  if (!label && !log_branch_id_wanted(id)) {
    return;
  }

  PACK_MSG_START(Branch, BRANCH, branch, 0);

  branch->id = id;
  branch->label = label;
  branch->cond_val = cond_val;

  PACK_MSG_END();
}

// SWITCH
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_switch(u64 id, s64 value, dfsan_label label) {
  if (!label) {
    return;
  }

  PACK_MSG_START(Switch, SWITCH, switch_data, 0);

  switch_data->id = id;
  switch_data->value = value;
  switch_data->label = label;

  PACK_MSG_END();
}

// GEP
extern "C" SANITIZER_INTERFACE_ATTRIBUTE
void dfsan_log_gep(u64 id, u64 *op_values, u32 num_var_ops,
                        dfsan_label label) {
  if (!label) {
    return;
  }

  PACK_MSG_START(Gep, GEP, gep, num_var_ops * sizeof(u64));
  gep->id = id;
  gep->num_var_ops = num_var_ops;
  gep->label = label;

  u64 *data_end = (u64 *)(gep + 1);
  internal_memcpy(data_end, op_values, num_var_ops * sizeof(u64));

  PACK_MSG_END();
}

// SELECT
// - cond_label is the label for the conditional
// - label is the label for the select.
// with logging enabled, the label for the select only depends
// on the values to avoid overtainting in O2 where simple ifs
// become selects.
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_select(u64 id, u64 true_val, u64 false_val, bool cond_val,
                 dfsan_label cond_label, dfsan_label label) {
  if (!label && !cond_label) {
    return;
  }

  PACK_MSG_START(Select, SELECT, select, 0);

  select->id = id;
  select->true_val = true_val;
  select->false_val = false_val;
  select->cond_label = cond_label;
  select->label = label;
  select->cond_val = cond_val;

  PACK_MSG_END();
}

// PHI Nodes
extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_phi_node(u64 id, u64 pred, unsigned int label) {
  if (!label) {
    return;
  }
  PACK_MSG_START(PHINode, PHI_NODE, phi, 0);
  phi->id = id;
  phi->pred = pred;
  phi->label = label;

  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_phi_implicit(u64 id, u64 branch_id, u64 value, bool cond_val,
                       dfsan_label label) {
  if (!label || !branch_id) {
    return;
  }
  PACK_MSG_START(PhiImplicit, PHI_IMPLICIT, phi, 0);
  phi->id = id;
  phi->branch_id = branch_id;
  phi->value = value;
  phi->label = label;
  phi->cond_val = cond_val;

  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_store_implicit(u64 id, uptr addr, u64 value, u64 size, u64 br0,
                         u64 br1, u64 br2, u64 br3, u64 dirmask,
                         dfsan_label label) {
  if (!label || !br0 || size == 0 || size > 8) {
    return;
  }
  u64 old_value = 0;
  internal_memcpy(&old_value, (const void *)addr, size);

  PACK_MSG_START(StoreImplicit, STORE_IMPLICIT, st, 0);
  st->id = id;
  st->addr = addr;
  st->value = value;
  st->old_value = old_value;
  st->branch_ids[0] = br0;
  st->branch_ids[1] = br1;
  st->branch_ids[2] = br2;
  st->branch_ids[3] = br3;
  st->label = label;
  st->size = (u8)size;
  st->cond_vals = (u8)dirmask;

  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_arg_implicit(u64 id, u64 argno, u64 value, u64 other, u64 n_other,
                       u64 size, u64 br0, u64 br1, u64 br2, u64 br3,
                       u64 dirmask, dfsan_label label) {
  if (!label || !br0 || size == 0 || size > 8 || argno > 255) {
    return;
  }

  PACK_MSG_START(ArgImplicit, ARG_IMPLICIT, ai, 0);
  ai->id = id;
  ai->value = value;
  ai->other_value = other;
  ai->branch_ids[0] = br0;
  ai->branch_ids[1] = br1;
  ai->branch_ids[2] = br2;
  ai->branch_ids[3] = br3;
  ai->label = label;
  ai->arg_num = (u8)argno;
  ai->size = (u8)size;
  ai->cond_vals = (u8)dirmask;
  ai->n_other = (u8)(n_other > 255 ? 255 : n_other);

  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_input(off64_t offset, size_t size, uptr dest, dfsan_label label) {
  PACK_MSG_START(Input, INPUT, input, 0);
  input->offset = offset;
  input->size = size;
  input->dest_addr = dest;
  input->label = label;

  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_output(u64 id, u64 src, size_t count) {
  // One mask byte per output byte: nonzero iff its shadow label is set.
  PACK_MSG_START(Output, OUTPUT, output, count);
  output->id = id;
  output->src = src;
  output->count = count;
  uint8_t *mask = (uint8_t *)(output + 1);
  for (size_t i = 0; i < count; i++)
    mask[i] = dfsan_read_label((const void *)(src + i), 1) != 0;
  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_input_fn(u64 id, u32 size_arg_num, size_t size,
                   u32 dest_arg_num, uptr dest,
                   dfsan_label size_label, dfsan_label dest_label) {
  size_t stack_size;
  u32 alloced_frames;
  u32 frame_count;
  u32 *frame_lens;
  char **frames;

  DFSAN_GET_STACK_TRACE(frames, frame_lens, alloced_frames,
                        frame_count, stack_size);

  PACK_MSG_START(InputFn, INPUT_FN, input, stack_size);

  input->id = id;
  input->size = size;
  input->dest_addr = dest;
  input->size_label = size_label;
  input->dest_label = dest_label;
  input->size_arg_num = size_arg_num;
  input->dest_arg_num = dest_arg_num;
  input->stack_num_frames = frame_count;

  DFSAN_PACK_STACK_TRACE(input, frames, frame_lens, frame_count);

  PACK_MSG_END();

  DFSAN_FREE_STACK_FRAME(frames, frame_lens, alloced_frames);
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_realloc(u64 id, u64 size, u64 ret_ptr, u64 old_ptr) {
  PACK_MSG_START(Realloc, REALLOC, alloc, 0);
  alloc->id = id;
  alloc->size = size;
  alloc->ret_ptr = ret_ptr;
  alloc->old_ptr = old_ptr;
  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_malloc(u64 id, u32 size_arg_num, size_t size, u64 address,
                 dfsan_label label) {
  size_t stack_size;
  u32 alloced_frames;
  u32 frame_count;
  u32 *frame_lens;
  char **frames;

  DFSAN_GET_STACK_TRACE(frames, frame_lens, alloced_frames,
                        frame_count, stack_size);

  PACK_MSG_START(Malloc, MALLOC, malloc, stack_size);
  malloc->id = id;
  malloc->size = size;
  malloc->address = address;
  malloc->size_arg_num = size_arg_num;
  malloc->label = label;
  malloc->stack_num_frames = frame_count;

  DFSAN_PACK_STACK_TRACE(malloc, frames, frame_lens, frame_count);

  PACK_MSG_END();

  DFSAN_FREE_STACK_FRAME(frames, frame_lens, alloced_frames);
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_calloc(u64 id, u32 nmemb_arg_num, u32 size_arg_num, size_t nmemb,
                 size_t size, u64 address, dfsan_label nmemb_label,
                 dfsan_label size_label) {
  size_t stack_size;
  u32 alloced_frames;
  u32 frame_count;
  u32 *frame_lens;
  char **frames;

  DFSAN_GET_STACK_TRACE(frames, frame_lens, alloced_frames,
                        frame_count, stack_size);

  PACK_MSG_START(Calloc, CALLOC, calloc, stack_size);
  calloc->id = id;
  calloc->nmemb = nmemb;
  calloc->size = size;
  calloc->address = address;
  calloc->nmemb_arg_num = nmemb_arg_num;
  calloc->size_arg_num = size_arg_num;
  calloc->nmemb_label = nmemb_label;
  calloc->size_label = size_label;
  calloc->stack_num_frames = frame_count;

  DFSAN_PACK_STACK_TRACE(calloc, frames, frame_lens, frame_count);

  PACK_MSG_END();

  DFSAN_FREE_STACK_FRAME(frames, frame_lens, alloced_frames);
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE
void dfsan_log_free(u64 address) {
  PACK_MSG_START(Free, FREE, free, 0);

  free->address = address;

  PACK_MSG_END();
}

// This is called when the compilar pass finds the libfuzzer entrypoint
// LLVMFuzzerTestOneInput. For oss-fuzz apps, we provide our own
// implementation of main() (see DFSanMain.cpp) which doesn't get compiled
// with instrumentation. LLVMFuzzerTestOneInput is the function that all
// oss-fuzz apps define as their entry point, so we introduce taint here
// and then log an message so the parser knows where it all came from. We
// use a special message, because in addition to introducing taint, the
// parser needs to create the corresponding buffer information.
extern "C" SANITIZER_INTERFACE_ATTRIBUTE
void dfsan_log_libfuzzer_entrypoint(const uint8_t *data, size_t size) {
  // I think it's okay if we don't check flags().taint_on (see
  // dfsan_custom.cpp:should_introduce_taint) since for oss-fuzz programs
  // the only source of taint shuld be this function.
  if (__dfsan_disable_logging || flags().dont_generate_taint) {
    return;
  }

  dfsan_label label = 1;
  dfsan_set_label(label, (void *) data, size);

  PACK_MSG_START(FuzzTaint, FUZZ_TAINT, fuzz_taint, 0);
  fuzz_taint->size = size;
  fuzz_taint->addr = (uptr) data;
  fuzz_taint->label = label;

  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_setjmp(u64 env) {
  PACK_MSG_START(JmpSpec, SETJMP, jmp, 0);
  jmp->env = env;
  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_longjmp(u64 env) {
  PACK_MSG_START(JmpSpec, LONGJMP, jmp, 0);
  jmp->env = env;
  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_ctype(u64 id, u64 mask, dfsan_label char_label) {
  if (!char_label) {
    return;
  }

  PACK_MSG_START(CType, CTYPE, ctype, 0);
  ctype->id = id;
  ctype->mask = mask;
  PACK_MSG_END();
}

void dfsan_log_fread(u64 id, u64 stream_id, u64 file_offset, u64 size,
                     u64 nmemb, u32 nmemb_label) {
  PACK_MSG_START(Fread, FREAD, msg, 0);
  msg->id          = id;
  msg->stream_id   = stream_id;
  msg->file_offset = file_offset;
  msg->size        = size;
  msg->nmemb       = nmemb;
  msg->nmemb_label = nmemb_label;
  PACK_MSG_END();
}

void dfsan_log_fgetc(u64 id, u64 stream_id, u64 file_offset) {
  PACK_MSG_START(Fgetc, FGETC, msg, 0);
  msg->id          = id;
  msg->stream_id   = stream_id;
  msg->file_offset = file_offset;
  PACK_MSG_END();
}

void dfsan_log_ftell(u64 id, u64 stream_id) {
  PACK_MSG_START(Ftell, FTELL, msg, 0);
  msg->id        = id;
  msg->stream_id = stream_id;
  PACK_MSG_END();
}

void dfsan_log_file_write(u64 id, u64 dev, u64 ino, u64 off, u64 count,
                          u64 size_before, u32 count_label) {
  PACK_MSG_START(FileWrite, FILE_WRITE, msg, 0);
  msg->id          = id;
  msg->dev         = dev;
  msg->ino         = ino;
  msg->off         = off;
  msg->count       = count;
  msg->size_before = size_before;
  msg->count_label = count_label;
  PACK_MSG_END();
}

void dfsan_log_file_data_write(u64 id, u64 dev, u64 ino, u64 file_off,
                               u64 addr, u64 count) {
  PACK_MSG_START(FileData, FILE_DATA_WRITE, msg, 0);
  msg->id       = id;
  msg->dev      = dev;
  msg->ino      = ino;
  msg->file_off = file_off;
  msg->addr     = addr;
  msg->count    = count;
  PACK_MSG_END();
}

void dfsan_log_file_data_read(u64 id, u64 dev, u64 ino, u64 file_off,
                              u64 addr, u64 count) {
  PACK_MSG_START(FileData, FILE_DATA_READ, msg, 0);
  msg->id       = id;
  msg->dev      = dev;
  msg->ino      = ino;
  msg->file_off = file_off;
  msg->addr     = addr;
  msg->count    = count;
  PACK_MSG_END();
}

void dfsan_log_stat_size(u64 id, u64 stream_id, u64 dev, u64 ino,
                         u64 size_addr, u64 size) {
  PACK_MSG_START(StatSize, STAT_SIZE, msg, 0);
  msg->id        = id;
  msg->stream_id = stream_id;
  msg->dev       = dev;
  msg->ino       = ino;
  msg->size_addr = size_addr;
  msg->size      = size;
  PACK_MSG_END();
}

void dfsan_log_feof(u64 id, u64 stream_id, u64 file_offset) {
  PACK_MSG_START(Feof, FEOF, msg, 0);
  msg->id          = id;
  msg->stream_id   = stream_id;
  msg->file_offset = file_offset;
  PACK_MSG_END();
}

void dfsan_log_fgets(u64 id, u64 stream_id, u64 file_offset) {
  PACK_MSG_START(Fgets, FGETS, msg, 0);
  msg->id          = id;
  msg->stream_id   = stream_id;
  msg->file_offset = file_offset;
  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_mem_compare(u64 id, uptr s1, uptr s2, u64 n, u64 bytes_read,
                      u8 case_insensitive) {
  PACK_MSG_START(MemCmp, MEM_COMPARE, mc, 2 * n);
  mc->id               = id;
  mc->s1               = s1;
  mc->s2               = s2;
  mc->n                = n;
  mc->bytes_read       = bytes_read;
  mc->case_insensitive = case_insensitive;

  uint8_t *data = (uint8_t *)(mc + 1);
  internal_memcpy(data,     (const void *)s1, n);
  internal_memcpy(data + n, (const void *)s2, n);
  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_sprintf(u64 id, uptr dest, u32 dest_arg_num, u64 n_bytes,
                  const SprintfStrSeg *str_segs, u32 n_str_segs,
                  const SprintfIntSeg *int_segs, u32 n_int_segs) {
  size_t str_segs_bytes = (size_t)n_str_segs * sizeof(SprintfStrSeg);
  size_t int_segs_bytes = (size_t)n_int_segs * sizeof(SprintfIntSeg);
  size_t extra = str_segs_bytes + int_segs_bytes + (size_t)n_bytes;
  PACK_MSG_START(Sprintf, SPRINTF, msg, extra);
  msg->id           = id;
  msg->dest         = dest;
  msg->dest_arg_num = dest_arg_num;
  msg->n_bytes      = n_bytes;
  msg->n_str_segs   = n_str_segs;
  msg->n_int_segs   = n_int_segs;
  SprintfStrSeg *str_out = (SprintfStrSeg *)(msg + 1);
  internal_memcpy(str_out, str_segs, str_segs_bytes);
  SprintfIntSeg *int_out = (SprintfIntSeg *)(str_out + n_str_segs);
  internal_memcpy(int_out, int_segs, int_segs_bytes);
  uint8_t *bytes_out = (uint8_t *)(int_out + n_int_segs);
  internal_memcpy(bytes_out, (const void *)dest, (size_t)n_bytes);
  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_sscanf(u64 id, uptr src, u32 n_items,
                 const ScanfStrSeg *str_segs, u32 n_str_segs,
                 const ScanfIntSeg *int_segs, u32 n_int_segs) {
  size_t str_segs_bytes = (size_t)n_str_segs * sizeof(ScanfStrSeg);
  size_t int_segs_bytes = (size_t)n_int_segs * sizeof(ScanfIntSeg);
  size_t extra = str_segs_bytes + int_segs_bytes;
  PACK_MSG_START(Sscanf, SSCANF, msg, extra);
  msg->id         = id;
  msg->src        = src;
  msg->n_items    = n_items;
  msg->n_str_segs = n_str_segs;
  msg->n_int_segs = n_int_segs;
  ScanfStrSeg *str_out = (ScanfStrSeg *)(msg + 1);
  internal_memcpy(str_out, str_segs, str_segs_bytes);
  ScanfIntSeg *int_out = (ScanfIntSeg *)(str_out + n_str_segs);
  internal_memcpy(int_out, int_segs, int_segs_bytes);
  PACK_MSG_END();
}

void dfsan_log_gmtime(u64 id, u64 timep, u64 tm_addr, s64 time_val,
                      s32 tm_sec, s32 tm_min, s32 tm_hour,
                      s32 tm_mday, s32 tm_mon, s32 tm_year,
                      s32 tm_wday, s32 tm_yday, s32 tm_isdst) {
  PACK_MSG_START(Gmtime, GMTIME, msg, 0);
  msg->id       = id;
  msg->timep    = timep;
  msg->tm_addr  = tm_addr;
  msg->time_val = time_val;
  msg->tm_sec   = tm_sec;  msg->tm_min   = tm_min;  msg->tm_hour  = tm_hour;
  msg->tm_mday  = tm_mday; msg->tm_mon   = tm_mon;  msg->tm_year  = tm_year;
  msg->tm_wday  = tm_wday; msg->tm_yday  = tm_yday; msg->tm_isdst = tm_isdst;
  PACK_MSG_END();
}

void dfsan_log_mktime(u64 id, u64 tm_addr, s64 time_val,
                      s32 tm_sec, s32 tm_min, s32 tm_hour,
                      s32 tm_mday, s32 tm_mon, s32 tm_year) {
  PACK_MSG_START(Mktime, MKTIME, msg, 0);
  msg->id       = id;
  msg->tm_addr  = tm_addr;
  msg->time_val = time_val;
  msg->tm_sec   = tm_sec; msg->tm_min  = tm_min; msg->tm_hour = tm_hour;
  msg->tm_mday  = tm_mday; msg->tm_mon = tm_mon;  msg->tm_year = tm_year;
  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_memmem(u64 id, uptr haystack, u64 haystack_len, u64 needle_len,
                 uptr ret_ptr, uptr needle) {
  PACK_MSG_START(MemMem, MEMMEM, mm, needle_len);
  mm->id           = id;
  mm->haystack     = haystack;
  mm->haystack_len = haystack_len;
  mm->needle_len   = needle_len;
  mm->ret_ptr      = ret_ptr;

  uint8_t *data = (uint8_t *)(mm + 1);
  internal_memcpy(data, (const void *)needle, needle_len);
  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_fscanf(u64 id, u64 stream_id, u64 file_offset, u32 n_items,
                 const ScanfStrSeg *str_segs, u32 n_str_segs,
                 const ScanfIntSeg *int_segs, u32 n_int_segs) {
  size_t str_segs_bytes = (size_t)n_str_segs * sizeof(ScanfStrSeg);
  size_t int_segs_bytes = (size_t)n_int_segs * sizeof(ScanfIntSeg);
  size_t extra = str_segs_bytes + int_segs_bytes;
  PACK_MSG_START(Fscanf, FSCANF, msg, extra);
  msg->id          = id;
  msg->stream_id   = stream_id;
  msg->file_offset = file_offset;
  msg->n_items     = n_items;
  msg->n_str_segs  = n_str_segs;
  msg->n_int_segs  = n_int_segs;
  ScanfStrSeg *str_out = (ScanfStrSeg *)(msg + 1);
  internal_memcpy(str_out, str_segs, str_segs_bytes);
  ScanfIntSeg *int_out = (ScanfIntSeg *)(str_out + n_str_segs);
  internal_memcpy(int_out, int_segs, int_segs_bytes);
  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE void
dfsan_log_scanf(u64 id, u64 file_offset, u32 n_items,
                const ScanfStrSeg *str_segs, u32 n_str_segs,
                const ScanfIntSeg *int_segs, u32 n_int_segs) {
  size_t str_segs_bytes = (size_t)n_str_segs * sizeof(ScanfStrSeg);
  size_t int_segs_bytes = (size_t)n_int_segs * sizeof(ScanfIntSeg);
  size_t extra = str_segs_bytes + int_segs_bytes;
  PACK_MSG_START(Scanf, SCANF, msg, extra);
  msg->id          = id;
  msg->file_offset = file_offset;
  msg->n_items     = n_items;
  msg->n_str_segs  = n_str_segs;
  msg->n_int_segs  = n_int_segs;
  ScanfStrSeg *str_out = (ScanfStrSeg *)(msg + 1);
  internal_memcpy(str_out, str_segs, str_segs_bytes);
  ScanfIntSeg *int_out = (ScanfIntSeg *)(str_out + n_str_segs);
  internal_memcpy(int_out, int_segs, int_segs_bytes);
  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE
void dfsan_log_cpp_new(u64 address, u64 size) {
  PACK_MSG_START(CppNew, CPP_NEW, msg, 0);
  msg->address = address;
  msg->size = size;
  PACK_MSG_END();
}

extern "C" SANITIZER_INTERFACE_ATTRIBUTE
void dfsan_log_cpp_delete(u64 address) {
  PACK_MSG_START(CppDelete, CPP_DELETE, msg, 0);
  msg->address = address;
  PACK_MSG_END();
}

} // namespace __dfsan
