//===-- dfsan_custom.cpp --------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of DataFlowSanitizer.
//
// This file defines the custom functions listed in done_abilist.txt.
//===----------------------------------------------------------------------===//

#include <arpa/inet.h>
#include <assert.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <link.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

// ioctl custom wrapper
#include <sys/ioctl.h>
#include <net/if.h>
#include <termios.h>

// wait custom wrapper
#include <sys/wait.h>

#include "dfsan/dfsan.h"
#include "dfsan/dfsan_chained_origin_depot.h"
#include "dfsan/dfsan_flags.h"
#include "dfsan/dfsan_log.h"
#include "dfsan/dfsan_thread.h"
#include "sanitizer_common/sanitizer_allocator_internal.h"
#include "sanitizer_common/sanitizer_common.h"
#include "sanitizer_common/sanitizer_internal_defs.h"
#include "sanitizer_common/sanitizer_linux.h"
#include "sanitizer_common/sanitizer_stackdepot.h"

using namespace __dfsan;


extern SANITIZER_INTERFACE_ATTRIBUTE THREADLOCAL u64 __dfsan_op_id_tls;

namespace __dfsan {

// Labels to help us identify what kind of call a given tainted value is from
static const dfsan_label read_label = 2;
static const dfsan_label fread_label = 3;
static const dfsan_label socket_label = 4;
static const dfsan_label scanf_label = 5;

// Util functions for wrappers that do logging
// Determines whether we should be doing logging-related "things".
// - __dfsan_disable_logging is a flag set at compile time.
// - flags().dont_generate_taint is a flag set at runtime.
inline bool should_log() {
  return !__dfsan_disable_logging && !flags().dont_generate_taint;
}

// Determines whether the passed function should introduce taint in
// the data that it's processing. Mostly relevant for input functions
// like read, recv, fread, etc.
inline bool should_introduce_taint(const char *fn) {
  // If logging is disabled then don't do it.
  if (!should_log()) {
    return false;
  }
  // If we haven't been told at runtime a particular function to introduce
  // taint on, then do it.
  if (!strlen(flags().taint_on)) {
    return true;
  }

  return !strcmp(flags().taint_on, fn);
}

// Files whose size the parser can model, keyed by (dev, ino) so that fds
// and paths resolve to the same file: the taint input (stream != 0, size is
// the stream's file_size variable) and files written with a tainted byte
// count (size is concrete plus the symbolic write deltas).  A stat of any
// other file stays concrete, as before.  Fixed-size: the runtime must not
// allocate in these hooks, and a run touches a handful of such files.
static const int kMaxSizedFiles = 64;
// File offset ranges that received tainted bytes, per file.  Reads of these
// ranges (read, pread, mmap) get their labels back.
static const int kMaxTaintedRanges = 32;
struct TaintedRange { u64 off; u64 len; };
struct SizedFile {
  u64 dev; u64 ino; u64 stream;
  TaintedRange ranges[kMaxTaintedRanges];
  int n_ranges;
};
static SizedFile sized_files[kMaxSizedFiles];
static int n_sized_files = 0;
static StaticSpinMutex sized_files_mu;

// Caller holds sized_files_mu.
static SizedFile *find_or_add_sized_file(u64 dev, u64 ino) {
  for (int i = 0; i < n_sized_files; i++)
    if (sized_files[i].dev == dev && sized_files[i].ino == ino)
      return &sized_files[i];
  if (n_sized_files >= kMaxSizedFiles)
    return nullptr;
  SizedFile *f = &sized_files[n_sized_files++];
  f->dev = dev; f->ino = ino; f->stream = 0; f->n_ranges = 0;
  return f;
}

static void note_sized_file(u64 dev, u64 ino, u64 stream) {
  SpinMutexLock l(&sized_files_mu);
  SizedFile *f = find_or_add_sized_file(dev, ino);
  if (f && stream)
    f->stream = stream;
}

static void note_tainted_range(u64 dev, u64 ino, u64 off, u64 len) {
  SpinMutexLock l(&sized_files_mu);
  SizedFile *f = find_or_add_sized_file(dev, ino);
  if (!f)
    return;
  // Extend the last range when the write continues it (the common
  // sequential spool); otherwise append, and when full widen the last one.
  if (f->n_ranges > 0) {
    TaintedRange *r = &f->ranges[f->n_ranges - 1];
    if (off <= r->off + r->len && off + len >= r->off) {
      u64 end = off + len > r->off + r->len ? off + len : r->off + r->len;
      if (off < r->off) r->off = off;
      r->len = end - r->off;
      return;
    }
  }
  if (f->n_ranges < kMaxTaintedRanges) {
    f->ranges[f->n_ranges].off = off;
    f->ranges[f->n_ranges].len = len;
    f->n_ranges++;
  } else {
    TaintedRange *r = &f->ranges[f->n_ranges - 1];
    u64 start = off < r->off ? off : r->off;
    u64 end = off + len > r->off + r->len ? off + len : r->off + r->len;
    r->off = start; r->len = end - start;
  }
}

static bool find_sized_file(u64 dev, u64 ino, u64 *stream) {
  SpinMutexLock l(&sized_files_mu);
  for (int i = 0; i < n_sized_files; i++) {
    if (sized_files[i].dev == dev && sized_files[i].ino == ino) {
      *stream = sized_files[i].stream;
      return true;
    }
  }
  return false;
}

static bool is_tracked_file(u64 dev, u64 ino) {
  SpinMutexLock l(&sized_files_mu);
  for (int i = 0; i < n_sized_files; i++)
    if (sized_files[i].dev == dev && sized_files[i].ino == ino)
      return true;
  return false;
}

static bool overlaps_tainted_range(u64 dev, u64 ino, u64 off, u64 len) {
  SpinMutexLock l(&sized_files_mu);
  for (int i = 0; i < n_sized_files; i++) {
    if (sized_files[i].dev != dev || sized_files[i].ino != ino)
      continue;
    for (int r = 0; r < sized_files[i].n_ranges; r++) {
      const TaintedRange &t = sized_files[i].ranges[r];
      if (off < t.off + t.len && off + len > t.off)
        return true;
    }
    return false;
  }
  return false;
}

// State captured before a write so that the records carry the offset the
// write starts at and the size the file had: the parser models
// size = max(size, off + count) per write, which is right for appends,
// overwrites and sparse extensions alike.
struct WriteCtx {
  bool ok;
  struct stat st;
  s64 pos;  // position before the write, -1 when unknown (pipes, sockets)
};

static void pre_write(int fd, WriteCtx *ctx) {
  ctx->ok = should_log() && fstat(fd, &ctx->st) == 0 && S_ISREG(ctx->st.st_mode);
  ctx->pos = ctx->ok ? (s64)lseek64(fd, 0, SEEK_CUR) : -1;
}

// After a successful write of `ret` bytes from `buf` at `off`.  Two records:
// FILE_WRITE for the size model (any write to a file already modelled, or
// one whose count is tainted), and FILE_DATA_WRITE for the bytes (tainted
// buffer, or an overwrite of bytes that were tainted -- the parser then
// drops the stale expressions).
static void post_write(int fd, const WriteCtx *ctx, s64 off, const void *buf,
                       size_t ret, dfsan_label count_label) {
  if (!ctx->ok || off < 0 || !ret)
    return;
  u64 dev = (u64)ctx->st.st_dev, ino = (u64)ctx->st.st_ino;
  bool tracked = is_tracked_file(dev, ino);
  if (count_label || tracked) {
    note_sized_file(dev, ino, 0);
    dfsan_log_file_write(__dfsan_op_id_tls, dev, ino, (u64)off, (u64)ret,
                         (u64)ctx->st.st_size, count_label);
  }
  if (dfsan_is_labeled(buf, ret)) {
    note_tainted_range(dev, ino, (u64)off, ret);
    dfsan_log_file_data_write(__dfsan_op_id_tls, dev, ino, (u64)off, (u64)buf,
                              (u64)ret);
  } else if (tracked && overlaps_tainted_range(dev, ino, (u64)off, ret)) {
    dfsan_log_file_data_write(__dfsan_op_id_tls, dev, ino, (u64)off, (u64)buf,
                              (u64)ret);
  }
}

// After a successful stat/fstat: clear the struct's labels, then label and
// log st_size when the file is one whose size the parser models.
static void label_stat_size(struct stat *buf) {
  dfsan_set_label(0, buf, sizeof(struct stat));
  if (!should_log())
    return;
  u64 stream = 0;
  if (!find_sized_file((u64)buf->st_dev, (u64)buf->st_ino, &stream))
    return;
  dfsan_set_label(fread_label, &buf->st_size, sizeof(buf->st_size));
  dfsan_log_stat_size(__dfsan_op_id_tls, stream, (u64)buf->st_dev,
                      (u64)buf->st_ino, (u64)&buf->st_size,
                      (u64)buf->st_size);
}

// Bytes [file_off, file_off + len) of fd's file were read into dest.  Any
// part that received tainted bytes gets its label back and is logged for
// the parser to restore the byte expressions.
void dfsan_relabel_file_read(int fd, u64 file_off, void *dest, uptr len) {
  if (!should_log() || !len || n_sized_files == 0)
    return;
  struct stat st;
  if (fstat(fd, &st) != 0)
    return;
  TaintedRange hits[kMaxTaintedRanges];
  int n_hits = 0;
  {
    SpinMutexLock l(&sized_files_mu);
    SizedFile *f = nullptr;
    for (int i = 0; i < n_sized_files; i++)
      if (sized_files[i].dev == (u64)st.st_dev &&
          sized_files[i].ino == (u64)st.st_ino)
        f = &sized_files[i];
    if (!f)
      return;
    for (int i = 0; i < f->n_ranges; i++) {
      u64 s = f->ranges[i].off > file_off ? f->ranges[i].off : file_off;
      u64 e1 = f->ranges[i].off + f->ranges[i].len, e2 = file_off + len;
      u64 e = e1 < e2 ? e1 : e2;
      if (s < e) { hits[n_hits].off = s; hits[n_hits].len = e - s; n_hits++; }
    }
  }
  for (int i = 0; i < n_hits; i++) {
    void *d = (char *)dest + (hits[i].off - file_off);
    dfsan_set_label(fread_label, d, hits[i].len);
    dfsan_log_file_data_read(__dfsan_op_id_tls, (u64)st.st_dev,
                             (u64)st.st_ino, hits[i].off, (u64)d, hits[i].len);
  }
}
} // namespace __dfsan

#define REPORT_NO_LOGGING_SUPPORT(name)                                        \
  if (flags().warn_on_no_logging_wrapper) {                                    \
    Report("Symbolic expression logging for %s not supported\n", name);        \
  }

#define CALL_WEAK_INTERCEPTOR_HOOK(f, ...)                                     \
  do {                                                                         \
    if (f)                                                                     \
      f(__VA_ARGS__);                                                          \
  } while (false)
#define DECLARE_WEAK_INTERCEPTOR_HOOK(f, ...) \
SANITIZER_INTERFACE_ATTRIBUTE SANITIZER_WEAK_ATTRIBUTE void f(__VA_ARGS__);

#define WRAPPER_ALIAS(fun, real)                                          \
  SANITIZER_INTERFACE_ATTRIBUTE void __dfsw_##fun() ALIAS(__dfsw_##real); \
  SANITIZER_INTERFACE_ATTRIBUTE void __dfso_##fun() ALIAS(__dfso_##real);

// Async-safe, non-reentrant spin lock.
class SignalSpinLocker {
 public:
  SignalSpinLocker() {
    sigset_t all_set;
    sigfillset(&all_set);
    pthread_sigmask(SIG_SETMASK, &all_set, &saved_thread_mask_);
    sigactions_mu.Lock();
  }
  ~SignalSpinLocker() {
    sigactions_mu.Unlock();
    pthread_sigmask(SIG_SETMASK, &saved_thread_mask_, nullptr);
  }

 private:
  static StaticSpinMutex sigactions_mu;
  sigset_t saved_thread_mask_;

  SignalSpinLocker(const SignalSpinLocker &) = delete;
  SignalSpinLocker &operator=(const SignalSpinLocker &) = delete;
};

StaticSpinMutex SignalSpinLocker::sigactions_mu;

extern "C" {
SANITIZER_INTERFACE_ATTRIBUTE int
__dfsw_stat(const char *path, struct stat *buf, dfsan_label path_label,
            dfsan_label buf_label, dfsan_label *ret_label) {
  int ret = stat(path, buf);
  if (ret == 0)
    __dfsan::label_stat_size(buf);
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_stat(
    const char *path, struct stat *buf, dfsan_label path_label,
    dfsan_label buf_label, dfsan_label *ret_label, dfsan_origin path_origin,
    dfsan_origin buf_origin, dfsan_origin *ret_origin) {
  int ret = __dfsw_stat(path, buf, path_label, buf_label, ret_label);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_fstat(int fd, struct stat *buf,
                                               dfsan_label fd_label,
                                               dfsan_label buf_label,
                                               dfsan_label *ret_label) {
  int ret = fstat(fd, buf);
  if (ret == 0)
    __dfsan::label_stat_size(buf);
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_fstat(
    int fd, struct stat *buf, dfsan_label fd_label, dfsan_label buf_label,
    dfsan_label *ret_label, dfsan_origin fd_origin, dfsan_origin buf_origin,
    dfsan_origin *ret_origin) {
  int ret = __dfsw_fstat(fd, buf, fd_label, buf_label, ret_label);
  return ret;
}

// With _FILE_OFFSET_BITS=64 (libgit2 and most autotools builds) the headers
// redirect stat/fstat to the 64 variants, so the calls reach these names.
SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_fstat64(int fd, struct stat64 *buf,
                                                 dfsan_label fd_label,
                                                 dfsan_label buf_label,
                                                 dfsan_label *ret_label) {
  int ret = fstat64(fd, buf);
  if (ret == 0)
    __dfsan::label_stat_size((struct stat *)buf);
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_fstat64(
    int fd, struct stat64 *buf, dfsan_label fd_label, dfsan_label buf_label,
    dfsan_label *ret_label, dfsan_origin fd_origin, dfsan_origin buf_origin,
    dfsan_origin *ret_origin) {
  return __dfsw_fstat64(fd, buf, fd_label, buf_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE int
__dfsw_stat64(const char *path, struct stat64 *buf, dfsan_label path_label,
              dfsan_label buf_label, dfsan_label *ret_label) {
  int ret = stat64(path, buf);
  if (ret == 0)
    __dfsan::label_stat_size((struct stat *)buf);
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_stat64(
    const char *path, struct stat64 *buf, dfsan_label path_label,
    dfsan_label buf_label, dfsan_label *ret_label, dfsan_origin path_origin,
    dfsan_origin buf_origin, dfsan_origin *ret_origin) {
  return __dfsw_stat64(path, buf, path_label, buf_label, ret_label);
}

static char *dfsan_strchr_with_label(const char *s, int c, size_t *bytes_read,
                                     dfsan_label s_label, dfsan_label c_label,
                                     dfsan_label *ret_label) {
  char *match_pos = nullptr;
  for (size_t i = 0;; ++i) {
    if (s[i] == c || s[i] == 0) {
      // If s[i] is the \0 at the end of the string, and \0 is not the
      // character we are searching for, then return null.
      *bytes_read = i + 1;
      match_pos = s[i] == 0 && c != 0 ? nullptr : const_cast<char *>(s + i);
      break;
    }
  }
  if (flags().strict_data_dependencies)
    *ret_label = s_label;
  else
    *ret_label = dfsan_union(dfsan_read_label(s, *bytes_read),
                             dfsan_union(s_label, c_label));

  // Only log if the operation is on tainted data
  if (*ret_label && should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_strindexof(my_id, 0, (uptr) s, strlen(s),
                          1, (uptr) match_pos, (uptr) &c);
  }

  return match_pos;
}

SANITIZER_INTERFACE_ATTRIBUTE char *__dfsw_strchr(const char *s, int c,
                                                  dfsan_label s_label,
                                                  dfsan_label c_label,
                                                  dfsan_label *ret_label) {
  size_t bytes_read;
  return dfsan_strchr_with_label(s, c, &bytes_read, s_label, c_label,
                                 ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE char *__dfso_strchr(
    const char *s, int c, dfsan_label s_label, dfsan_label c_label,
    dfsan_label *ret_label, dfsan_origin s_origin, dfsan_origin c_origin,
    dfsan_origin *ret_origin) {
  size_t bytes_read;
  char *r =
      dfsan_strchr_with_label(s, c, &bytes_read, s_label, c_label, ret_label);
  if (flags().strict_data_dependencies) {
    *ret_origin = s_origin;
  } else if (*ret_label) {
    dfsan_origin o = dfsan_read_origin_of_first_taint(s, bytes_read);
    *ret_origin = o ? o : (s_label ? s_origin : c_origin);
  }
  return r;
}

SANITIZER_INTERFACE_ATTRIBUTE char *__dfsw_strpbrk(const char *s,
                                                   const char *accept,
                                                   dfsan_label s_label,
                                                   dfsan_label accept_label,
                                                   dfsan_label *ret_label) {
  const char *ret = strpbrk(s, accept);
  if (flags().strict_data_dependencies) {
    *ret_label = ret ? s_label : 0;
  } else {
    size_t s_bytes_read = (ret ? ret - s : strlen(s)) + 1;
    *ret_label =
        dfsan_union(dfsan_read_label(s, s_bytes_read),
                    dfsan_union(dfsan_read_label(accept, strlen(accept) + 1),
                                dfsan_union(s_label, accept_label)));
  }
  return const_cast<char *>(ret);
}

SANITIZER_INTERFACE_ATTRIBUTE char *__dfso_strpbrk(
    const char *s, const char *accept, dfsan_label s_label,
    dfsan_label accept_label, dfsan_label *ret_label, dfsan_origin s_origin,
    dfsan_origin accept_origin, dfsan_origin *ret_origin) {
  const char *ret = __dfsw_strpbrk(s, accept, s_label, accept_label, ret_label);
  if (flags().strict_data_dependencies) {
    if (ret)
      *ret_origin = s_origin;
  } else {
    if (*ret_label) {
      size_t s_bytes_read = (ret ? ret - s : strlen(s)) + 1;
      dfsan_origin o = dfsan_read_origin_of_first_taint(s, s_bytes_read);
      if (o) {
        *ret_origin = o;
      } else {
        o = dfsan_read_origin_of_first_taint(accept, strlen(accept) + 1);
        *ret_origin = o ? o : (s_label ? s_origin : accept_origin);
      }
    }
  }
  return const_cast<char *>(ret);
}

SANITIZER_INTERFACE_ATTRIBUTE char *__dfsw_strsep(char **s, const char *delim,
                                                  dfsan_label s_label,
                                                  dfsan_label delim_label,
                                                  dfsan_label *ret_label) {
  dfsan_label base_label = dfsan_read_label(s, sizeof(*s));
  char *base = *s;
  char *res = strsep(s, delim);
  if (res != *s) {
    char *token_start = res;
    int token_length = strlen(res);
    // the delimiter byte has been set to NULL
    dfsan_set_label(0, token_start + token_length, 1);
  }

  if (flags().strict_data_dependencies) {
    *ret_label = res ? base_label : 0;
  } else {
    size_t s_bytes_read = (res ? strlen(res) : strlen(base)) + 1;
    *ret_label = dfsan_union(
        dfsan_union(base_label, dfsan_read_label(base, sizeof(s_bytes_read))),
        dfsan_union(dfsan_read_label(delim, strlen(delim) + 1),
                    dfsan_union(s_label, delim_label)));
  }

  return res;
}

SANITIZER_INTERFACE_ATTRIBUTE char *__dfso_strsep(
    char **s, const char *delim, dfsan_label s_label, dfsan_label delim_label,
    dfsan_label *ret_label, dfsan_origin s_origin, dfsan_origin delim_origin,
    dfsan_origin *ret_origin) {
  dfsan_origin base_origin = dfsan_read_origin_of_first_taint(s, sizeof(*s));
  char *res = __dfsw_strsep(s, delim, s_label, delim_label, ret_label);
  if (flags().strict_data_dependencies) {
    if (res)
      *ret_origin = base_origin;
  } else {
    if (*ret_label) {
      if (base_origin) {
        *ret_origin = base_origin;
      } else {
        dfsan_origin o =
            dfsan_read_origin_of_first_taint(delim, strlen(delim) + 1);
        *ret_origin = o ? o : (s_label ? s_origin : delim_origin);
      }
    }
  }

  return res;
}

static int dfsan_memcmp_bcmp(const void *s1, const void *s2, size_t n,
                             size_t *bytes_read) {
  const char *cs1 = (const char *) s1, *cs2 = (const char *) s2;
  for (size_t i = 0; i != n; ++i) {
    if (cs1[i] != cs2[i]) {
      *bytes_read = i + 1;
      return cs1[i] - cs2[i];
    }
  }
  *bytes_read = n;
  return 0;
}

static dfsan_label dfsan_get_memcmp_label(const void *s1, const void *s2,
                                          size_t pos) {
  if (flags().strict_data_dependencies) {
    return 0;
  }
  return dfsan_union(dfsan_read_label(s1, pos), dfsan_read_label(s2, pos));
}

static void dfsan_get_memcmp_origin(const void *s1, const void *s2, size_t pos,
                                    dfsan_label *ret_label,
                                    dfsan_origin *ret_origin) {
  *ret_label = dfsan_get_memcmp_label(s1, s2, pos);
  if (*ret_label == 0)
    return;
  dfsan_origin o = dfsan_read_origin_of_first_taint(s1, pos);
  *ret_origin = o ? o : dfsan_read_origin_of_first_taint(s2, pos);
}

static int dfsan_memcmp_bcmp_label(const void *s1, const void *s2, size_t n,
                                   dfsan_label *ret_label) {
  size_t bytes_read;
  int r = dfsan_memcmp_bcmp(s1, s2, n, &bytes_read);
  *ret_label = dfsan_get_memcmp_label(s1, s2, bytes_read);

  if (__dfsan::should_log()) {
    dfsan_label s1_label = dfsan_read_label(s1, bytes_read);
    dfsan_label s2_label = dfsan_read_label(s2, bytes_read);
    if (s1_label || s2_label) {
      u64 my_id = __dfsan_op_id_tls;
      dfsan_log_mem_compare(my_id, (uptr)s1, (uptr)s2, n, bytes_read, 0);
    }
  }

  return r;
}

static int dfsan_memcmp_bcmp_origin(const void *s1, const void *s2, size_t n,
                                    dfsan_label *ret_label,
                                    dfsan_origin *ret_origin) {
  size_t bytes_read;
  int r = dfsan_memcmp_bcmp(s1, s2, n, &bytes_read);
  dfsan_get_memcmp_origin(s1, s2, bytes_read, ret_label, ret_origin);
  return r;
}

DECLARE_WEAK_INTERCEPTOR_HOOK(dfsan_weak_hook_memcmp, uptr caller_pc,
                              const void *s1, const void *s2, size_t n,
                              dfsan_label s1_label, dfsan_label s2_label,
                              dfsan_label n_label)

DECLARE_WEAK_INTERCEPTOR_HOOK(dfsan_weak_hook_origin_memcmp, uptr caller_pc,
                              const void *s1, const void *s2, size_t n,
                              dfsan_label s1_label, dfsan_label s2_label,
                              dfsan_label n_label, dfsan_origin s1_origin,
                              dfsan_origin s2_origin, dfsan_origin n_origin)

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_memcmp(const void *s1, const void *s2,
                                                size_t n, dfsan_label s1_label,
                                                dfsan_label s2_label,
                                                dfsan_label n_label,
                                                dfsan_label *ret_label) {
  CALL_WEAK_INTERCEPTOR_HOOK(dfsan_weak_hook_memcmp, GET_CALLER_PC(), s1, s2, n,
                             s1_label, s2_label, n_label);
  return dfsan_memcmp_bcmp_label(s1, s2, n, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_memcmp(
    const void *s1, const void *s2, size_t n, dfsan_label s1_label,
    dfsan_label s2_label, dfsan_label n_label, dfsan_label *ret_label,
    dfsan_origin s1_origin, dfsan_origin s2_origin, dfsan_origin n_origin,
    dfsan_origin *ret_origin) {
  CALL_WEAK_INTERCEPTOR_HOOK(dfsan_weak_hook_origin_memcmp, GET_CALLER_PC(), s1,
                             s2, n, s1_label, s2_label, n_label, s1_origin,
                             s2_origin, n_origin);
  return dfsan_memcmp_bcmp_origin(s1, s2, n, ret_label, ret_origin);
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_bcmp(const void *s1, const void *s2,
                                              size_t n, dfsan_label s1_label,
                                              dfsan_label s2_label,
                                              dfsan_label n_label,
                                              dfsan_label *ret_label) {
  return dfsan_memcmp_bcmp_label(s1, s2, n, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_bcmp(
    const void *s1, const void *s2, size_t n, dfsan_label s1_label,
    dfsan_label s2_label, dfsan_label n_label, dfsan_label *ret_label,
    dfsan_origin s1_origin, dfsan_origin s2_origin, dfsan_origin n_origin,
    dfsan_origin *ret_origin) {
  return dfsan_memcmp_bcmp_origin(s1, s2, n, ret_label, ret_origin);
}

// When n == 0, compare strings without byte limit.
// When n > 0, compare the first (at most) n bytes of s1 and s2.
static int dfsan_strncmp(const char *s1, const char *s2, size_t n,
                         size_t *bytes_read) {
  for (size_t i = 0;; ++i) {
    if (s1[i] != s2[i] || s1[i] == 0 || s2[i] == 0 || (n > 0 && i == n - 1)) {
      *bytes_read = i + 1;
      return s1[i] - s2[i];
    }
  }
}

DECLARE_WEAK_INTERCEPTOR_HOOK(dfsan_weak_hook_strcmp, uptr caller_pc,
                              const char *s1, const char *s2,
                              dfsan_label s1_label, dfsan_label s2_label)

DECLARE_WEAK_INTERCEPTOR_HOOK(dfsan_weak_hook_origin_strcmp, uptr caller_pc,
                              const char *s1, const char *s2,
                              dfsan_label s1_label, dfsan_label s2_label,
                              dfsan_origin s1_origin, dfsan_origin s2_origin)

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_strcmp(const char *s1, const char *s2,
                                                dfsan_label s1_label,
                                                dfsan_label s2_label,
                                                dfsan_label *ret_label) {
  CALL_WEAK_INTERCEPTOR_HOOK(dfsan_weak_hook_strcmp, GET_CALLER_PC(), s1, s2,
                             s1_label, s2_label);
  size_t bytes_read;
  int r = dfsan_strncmp(s1, s2, 0, &bytes_read);
  *ret_label = dfsan_get_memcmp_label(s1, s2, bytes_read);

  if (__dfsan::should_log()) {
    size_t s1_len = strlen(s1), s2_len = strlen(s2);
    size_t n = (s1_len < s2_len ? s1_len : s2_len) + 1;
    dfsan_label s1_label = dfsan_read_label(s1, n);
    dfsan_label s2_label = dfsan_read_label(s2, n);
    if (s1_label || s2_label) {
      u64 my_id = __dfsan_op_id_tls;
      dfsan_log_mem_compare(my_id, (uptr)s1, (uptr)s2, n, bytes_read, 0);
    }
  }

  return r;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_strcmp(
    const char *s1, const char *s2, dfsan_label s1_label, dfsan_label s2_label,
    dfsan_label *ret_label, dfsan_origin s1_origin, dfsan_origin s2_origin,
    dfsan_origin *ret_origin) {
  CALL_WEAK_INTERCEPTOR_HOOK(dfsan_weak_hook_origin_strcmp, GET_CALLER_PC(), s1,
                             s2, s1_label, s2_label, s1_origin, s2_origin);
  size_t bytes_read;
  int r = dfsan_strncmp(s1, s2, 0, &bytes_read);
  dfsan_get_memcmp_origin(s1, s2, bytes_read, ret_label, ret_origin);
  return r;
}

// When n == 0, compare strings without byte limit.
// When n > 0, compare the first (at most) n bytes of s1 and s2.
static int dfsan_strncasecmp(const char *s1, const char *s2, size_t n,
                             size_t *bytes_read) {
  for (size_t i = 0;; ++i) {
    char s1_lower = tolower(s1[i]);
    char s2_lower = tolower(s2[i]);

    if (s1_lower != s2_lower || s1[i] == 0 || s2[i] == 0 ||
        (n > 0 && i == n - 1)) {
      *bytes_read = i + 1;
      return s1_lower - s2_lower;
    }
  }
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_strcasecmp(const char *s1,
                                                    const char *s2,
                                                    dfsan_label s1_label,
                                                    dfsan_label s2_label,
                                                    dfsan_label *ret_label) {
  size_t bytes_read;
  int r = dfsan_strncasecmp(s1, s2, 0, &bytes_read);
  *ret_label = dfsan_get_memcmp_label(s1, s2, bytes_read);

  if (__dfsan::should_log()) {
    size_t s1_len = strlen(s1), s2_len = strlen(s2);
    size_t n = (s1_len < s2_len ? s1_len : s2_len) + 1;
    dfsan_label s1_label = dfsan_read_label(s1, n);
    dfsan_label s2_label = dfsan_read_label(s2, n);
    if (s1_label || s2_label) {
      u64 my_id = __dfsan_op_id_tls;
      dfsan_log_mem_compare(my_id, (uptr)s1, (uptr)s2, n, bytes_read, 1);
    }
  }

  return r;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_strcasecmp(
    const char *s1, const char *s2, dfsan_label s1_label, dfsan_label s2_label,
    dfsan_label *ret_label, dfsan_origin s1_origin, dfsan_origin s2_origin,
    dfsan_origin *ret_origin) {
  size_t bytes_read;
  int r = dfsan_strncasecmp(s1, s2, 0, &bytes_read);
  dfsan_get_memcmp_origin(s1, s2, bytes_read, ret_label, ret_origin);
  return r;
}

DECLARE_WEAK_INTERCEPTOR_HOOK(dfsan_weak_hook_strncmp, uptr caller_pc,
                              const char *s1, const char *s2, size_t n,
                              dfsan_label s1_label, dfsan_label s2_label,
                              dfsan_label n_label)

DECLARE_WEAK_INTERCEPTOR_HOOK(dfsan_weak_hook_origin_strncmp, uptr caller_pc,
                              const char *s1, const char *s2, size_t n,
                              dfsan_label s1_label, dfsan_label s2_label,
                              dfsan_label n_label, dfsan_origin s1_origin,
                              dfsan_origin s2_origin, dfsan_origin n_origin)

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_strncmp(const char *s1, const char *s2,
                                                 size_t n, dfsan_label s1_label,
                                                 dfsan_label s2_label,
                                                 dfsan_label n_label,
                                                 dfsan_label *ret_label) {
  if (n == 0) {
    *ret_label = 0;
    return 0;
  }

  CALL_WEAK_INTERCEPTOR_HOOK(dfsan_weak_hook_strncmp, GET_CALLER_PC(), s1, s2,
                             n, s1_label, s2_label, n_label);

  size_t bytes_read;
  int r = dfsan_strncmp(s1, s2, n, &bytes_read);
  *ret_label = dfsan_get_memcmp_label(s1, s2, bytes_read);

  if (__dfsan::should_log()) {
    // Use bytes_read (not n) for shadow reads — n can be a sentinel like
    // INT_MAX, and walking that much shadow memory would SIGSEGV.
    dfsan_label s1_label = dfsan_read_label(s1, bytes_read);
    dfsan_label s2_label = dfsan_read_label(s2, bytes_read);
    if (s1_label || s2_label) {
      u64 my_id = __dfsan_op_id_tls;
      // Cap n to the effective comparison length: with a huge n, strncmp
      // degenerates to strcmp, bounded by the shorter string's null
      // terminator. Without this, the logger would memcpy n bytes from
      // each string and the parser would loop n times.
      size_t s1_len = strlen(s1), s2_len = strlen(s2);
      size_t log_n = (s1_len < s2_len ? s1_len : s2_len) + 1;
      if (log_n > n) log_n = n;
      dfsan_log_mem_compare(my_id, (uptr)s1, (uptr)s2, log_n, bytes_read, 0);
    }
  }

  return r;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_strncmp(
    const char *s1, const char *s2, size_t n, dfsan_label s1_label,
    dfsan_label s2_label, dfsan_label n_label, dfsan_label *ret_label,
    dfsan_origin s1_origin, dfsan_origin s2_origin, dfsan_origin n_origin,
    dfsan_origin *ret_origin) {
  if (n == 0) {
    *ret_label = 0;
    return 0;
  }

  CALL_WEAK_INTERCEPTOR_HOOK(dfsan_weak_hook_origin_strncmp, GET_CALLER_PC(),
                             s1, s2, n, s1_label, s2_label, n_label, s1_origin,
                             s2_origin, n_origin);

  size_t bytes_read;
  int r = dfsan_strncmp(s1, s2, n, &bytes_read);
  dfsan_get_memcmp_origin(s1, s2, bytes_read, ret_label, ret_origin);
  return r;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_strncasecmp(
    const char *s1, const char *s2, size_t n, dfsan_label s1_label,
    dfsan_label s2_label, dfsan_label n_label, dfsan_label *ret_label) {
  if (n == 0) {
    *ret_label = 0;
    return 0;
  }

  size_t bytes_read;
  int r = dfsan_strncasecmp(s1, s2, n, &bytes_read);
  *ret_label = dfsan_get_memcmp_label(s1, s2, bytes_read);

  if (__dfsan::should_log()) {
    // Use bytes_read (not n) for shadow reads — see __dfsw_strncmp.
    dfsan_label s1_label = dfsan_read_label(s1, bytes_read);
    dfsan_label s2_label = dfsan_read_label(s2, bytes_read);
    if (s1_label || s2_label) {
      u64 my_id = __dfsan_op_id_tls;
      // Cap n to effective comparison length — see __dfsw_strncmp.
      size_t s1_len = strlen(s1), s2_len = strlen(s2);
      size_t log_n = (s1_len < s2_len ? s1_len : s2_len) + 1;
      if (log_n > n) log_n = n;
      dfsan_log_mem_compare(my_id, (uptr)s1, (uptr)s2, log_n, bytes_read, 1);
    }
  }

  return r;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_strncasecmp(
    const char *s1, const char *s2, size_t n, dfsan_label s1_label,
    dfsan_label s2_label, dfsan_label n_label, dfsan_label *ret_label,
    dfsan_origin s1_origin, dfsan_origin s2_origin, dfsan_origin n_origin,
    dfsan_origin *ret_origin) {
  if (n == 0) {
    *ret_label = 0;
    return 0;
  }

  size_t bytes_read;
  int r = dfsan_strncasecmp(s1, s2, n, &bytes_read);
  dfsan_get_memcmp_origin(s1, s2, bytes_read, ret_label, ret_origin);
  return r;
}

SANITIZER_INTERFACE_ATTRIBUTE void *__dfsw_calloc(
    size_t nmemb, size_t size, dfsan_label nmemb_label,
    dfsan_label size_label, dfsan_label *ret_label) {
  void *p = calloc(nmemb, size);
  if (!p) {
    // A failed allocation: nothing to label or to log (see do_malloc).
    *ret_label = 0;
    return p;
  }
  if (__dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_calloc(my_id, 0, 1, nmemb, size, (u64) p,
                     nmemb_label, size_label);
  }

  // Don't taint the newly allocated data, nor the returned pointer
  dfsan_set_label(0, p, nmemb * size);
  *ret_label = 0;
  return p;
}

SANITIZER_INTERFACE_ATTRIBUTE void *__dfso_calloc(
    size_t nmemb, size_t size, dfsan_label nmemb_label, dfsan_label size_label,
    dfsan_label *ret_label, dfsan_origin nmemb_origin, dfsan_origin size_origin,
    dfsan_origin ret_origin) {
  void *ret = calloc(nmemb, size);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE size_t
__dfsw_strlen(const char *s, dfsan_label s_label, dfsan_label *ret_label) {
  size_t ret = strlen(s);
  if (flags().strict_data_dependencies) {
    *ret_label = 0;
  } else {
    *ret_label = dfsan_read_label(s, ret + 1);
  }

  if (*ret_label && should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    char substr = '\0';
    dfsan_log_strindexof(my_id, 0, (uptr) s, ret, 1, (uptr) (s + ret),
                         (uptr) &substr);
  }

  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE size_t __dfso_strlen(const char *s,
                                                   dfsan_label s_label,
                                                   dfsan_label *ret_label,
                                                   dfsan_origin s_origin,
                                                   dfsan_origin *ret_origin) {
  size_t ret = __dfsw_strlen(s, s_label, ret_label);
  if (!flags().strict_data_dependencies)
    *ret_origin = dfsan_read_origin_of_first_taint(s, ret + 1);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE size_t __dfsw_strnlen(const char *s,
                                                    size_t maxlen,
                                                    dfsan_label s_label,
                                                    dfsan_label maxlen_label,
                                                    dfsan_label *ret_label) {
  size_t ret = strnlen(s, maxlen);
  if (flags().strict_data_dependencies) {
    *ret_label = 0;
  } else {
    size_t full_len = strlen(s);
    size_t covered_len = maxlen > (full_len + 1) ? (full_len + 1) : maxlen;
    *ret_label = dfsan_union(maxlen_label, dfsan_read_label(s, covered_len));
  }

  if (*ret_label && should_log()) {
    Printf("WARNING: Logging 'strnlen'! Make sure that the 'maxlen' parameter "
           "is not tainted. We currently only support logging for when the "
           "string is tainted\n");

    u64 my_id = __dfsan_op_id_tls;
    char substr = '\0';
    dfsan_log_strindexof(my_id, 0, (uptr) s, ret, 1, (uptr) (s + ret),
                         (uptr) &substr);
  }
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE size_t __dfso_strnlen(
    const char *s, size_t maxlen, dfsan_label s_label, dfsan_label maxlen_label,
    dfsan_label *ret_label, dfsan_origin s_origin, dfsan_origin maxlen_origin,
    dfsan_origin *ret_origin) {
  size_t ret = __dfsw_strnlen(s, maxlen, s_label, maxlen_label, ret_label);
  if (!flags().strict_data_dependencies) {
    size_t full_len = strlen(s);
    size_t covered_len = maxlen > (full_len + 1) ? (full_len + 1) : maxlen;
    dfsan_origin o = dfsan_read_origin_of_first_taint(s, covered_len);
    *ret_origin = o ? o : maxlen_origin;
  }
  return ret;
}

// Wrappers for the cctype predicates.
//
// In C, <ctype.h> expands these to macros that do a __ctype_b_loc table
// lookup; the DFSan instrumentation pass detects that `and` pattern and emits
// a CTYPE message with the appropriate mask without needing a wrapper.
//
// In C++, <cctype> compiles them to direct function calls.  Since the macro
// path is never taken, the pass cannot detect the pattern, so these custom
// wrappers emit the equivalent CTYPE message explicitly.
#define DFSAN_CCTYPE_WRAPPER(fn, mask)                                         \
  SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_##fn(                               \
      int c, dfsan_label c_label, dfsan_label *ret_label) {                    \
    int ret = fn(c);                                                           \
    *ret_label = c_label;                                                      \
    if (c_label && should_log()) {                                             \
      u64 my_id = __dfsan_op_id_tls;                                           \
      dfsan_log_ctype(my_id, mask, c_label);                                   \
    }                                                                          \
    return ret;                                                                \
  }

DFSAN_CCTYPE_WRAPPER(isalnum,  0x0008)
DFSAN_CCTYPE_WRAPPER(isalpha,  0x0400)
DFSAN_CCTYPE_WRAPPER(isblank,  0x0001)
DFSAN_CCTYPE_WRAPPER(iscntrl,  0x0002)
// Note: clang inlines isdigit as a builtin arithmetic expression
// ((c - '0') < 10u) before the DFSan pass runs, so this wrapper is never
// called in practice. The constraint is captured through the arithmetic.
DFSAN_CCTYPE_WRAPPER(isdigit,  0x0800)
DFSAN_CCTYPE_WRAPPER(isgraph,  0x8000)
DFSAN_CCTYPE_WRAPPER(islower,  0x0200)
DFSAN_CCTYPE_WRAPPER(isprint,  0x4000)
DFSAN_CCTYPE_WRAPPER(ispunct,  0x0004)
DFSAN_CCTYPE_WRAPPER(isspace,  0x2000)
DFSAN_CCTYPE_WRAPPER(isupper,  0x0100)
DFSAN_CCTYPE_WRAPPER(isxdigit, 0x1000)

#undef DFSAN_CCTYPE_WRAPPER

static void *dfsan_memmove(void *dest, const void *src, size_t n) {
  dfsan_label *sdest = shadow_for(dest);
  const dfsan_label *ssrc = shadow_for(src);
  internal_memmove((void *)sdest, (const void *)ssrc, n * sizeof(dfsan_label));
  return internal_memmove(dest, src, n);
}

static void *dfsan_memmove_with_origin(void *dest, const void *src, size_t n) {
  dfsan_mem_origin_transfer(dest, src, n);
  return dfsan_memmove(dest, src, n);
}

static void *dfsan_memcpy(void *dest, const void *src, size_t n) {
  dfsan_mem_shadow_transfer(dest, src, n);
  return internal_memcpy(dest, src, n);
}

static void *dfsan_memcpy_with_origin(void *dest, const void *src, size_t n) {
  dfsan_mem_origin_transfer(dest, src, n);
  return dfsan_memcpy(dest, src, n);
}

static void dfsan_memset(void *s, int c, dfsan_label c_label, size_t n) {
  internal_memset(s, c, n);
  dfsan_set_label(c_label, s, n);
}

static void dfsan_memset_with_origin(void *s, int c, dfsan_label c_label,
                                     dfsan_origin c_origin, size_t n) {
  internal_memset(s, c, n);
  dfsan_set_label_origin(c_label, c_origin, s, n);
}

SANITIZER_INTERFACE_ATTRIBUTE
void *__dfsw_memcpy(void *dest, const void *src, size_t n,
                    dfsan_label dest_label, dfsan_label src_label,
                    dfsan_label n_label, dfsan_label *ret_label) {
  *ret_label = dest_label;
  if (__dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_memtransfer(my_id, (uptr)dest, (uptr)src, (u64)n, 1, dest_label,
                          src_label, n_label);
  }
  return dfsan_memcpy(dest, src, n);
}

SANITIZER_INTERFACE_ATTRIBUTE
void *__dfso_memcpy(void *dest, const void *src, size_t n,
                    dfsan_label dest_label, dfsan_label src_label,
                    dfsan_label n_label, dfsan_label *ret_label,
                    dfsan_origin dest_origin, dfsan_origin src_origin,
                    dfsan_origin n_origin, dfsan_origin *ret_origin) {
  *ret_label = dest_label;
  *ret_origin = dest_origin;
  if (__dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_memtransfer(my_id, (uptr)dest, (uptr)src, (u64)n, 1, dest_label,
                          src_label, n_label);
  }
  return dfsan_memcpy_with_origin(dest, src, n);
}

SANITIZER_INTERFACE_ATTRIBUTE
void *__dfsw_wmemcpy(wchar_t *dest, const wchar_t *src, size_t n,
                     dfsan_label dest_label, dfsan_label src_label,
                     dfsan_label n_label, dfsan_label *ret_label) {
  *ret_label = dest_label;
  const size_t width = sizeof(*dest);

  if (__dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_memtransfer(my_id, (uptr)dest, (uptr)src, (u64)n, width,
                          dest_label, src_label, n_label);
  }
  return dfsan_memcpy(dest, src, n * width);
}

SANITIZER_INTERFACE_ATTRIBUTE
void *__dfso_wmemcpy(wchar_t *dest, const wchar_t *src, size_t n,
                    dfsan_label dest_label, dfsan_label src_label,
                    dfsan_label n_label, dfsan_label *ret_label,
                    dfsan_origin dest_origin, dfsan_origin src_origin,
                    dfsan_origin n_origin, dfsan_origin *ret_origin) {
  *ret_label = dest_label;
  *ret_origin = dest_origin;
  const size_t width = sizeof(*dest);

  if (__dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_memtransfer(my_id, (uptr)dest, (uptr)src, (u64)n, width,
                          dest_label, src_label, n_label);
  }
  return dfsan_memcpy_with_origin(dest, src, n * width);
}

SANITIZER_INTERFACE_ATTRIBUTE
void *__dfsw_memmove(void *dest, const void *src, size_t n,
                     dfsan_label dest_label, dfsan_label src_label,
                     dfsan_label n_label, dfsan_label *ret_label) {
  *ret_label = dest_label;
  return dfsan_memmove(dest, src, n);
}

SANITIZER_INTERFACE_ATTRIBUTE
void *__dfso_memmove(void *dest, const void *src, size_t n,
                     dfsan_label dest_label, dfsan_label src_label,
                     dfsan_label n_label, dfsan_label *ret_label,
                     dfsan_origin dest_origin, dfsan_origin src_origin,
                     dfsan_origin n_origin, dfsan_origin *ret_origin) {
  *ret_label = dest_label;
  *ret_origin = dest_origin;
  return dfsan_memmove_with_origin(dest, src, n);
}

SANITIZER_INTERFACE_ATTRIBUTE
void *__dfsw_memset(void *s, int c, size_t n,
                    dfsan_label s_label, dfsan_label c_label,
                    dfsan_label n_label, dfsan_label *ret_label) {
  dfsan_memset(s, c, c_label, n);
  if (__dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_memset(my_id, (uptr)s, n, 1, c_label);
  }
  *ret_label = s_label;
  return s;
}

SANITIZER_INTERFACE_ATTRIBUTE
void *__dfso_memset(void *s, int c, size_t n, dfsan_label s_label,
                    dfsan_label c_label, dfsan_label n_label,
                    dfsan_label *ret_label, dfsan_origin s_origin,
                    dfsan_origin c_origin, dfsan_origin n_origin,
                    dfsan_origin *ret_origin) {
  if (__dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_memset(my_id, (uptr)s, n, 1, c_label);
  }
  dfsan_memset_with_origin(s, c, c_label, c_origin, n);
  *ret_label = s_label;
  *ret_origin = s_origin;
  return s;
}

SANITIZER_INTERFACE_ATTRIBUTE char *__dfsw_strcat(char *dest, const char *src,
                                                  dfsan_label dest_label,
                                                  dfsan_label src_label,
                                                  dfsan_label *ret_label) {
  size_t dest_len = strlen(dest);
  char *ret = strcat(dest, src);
  dfsan_mem_shadow_transfer(dest + dest_len, src, strlen(src));
  *ret_label = dest_label;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE char *__dfso_strcat(
    char *dest, const char *src, dfsan_label dest_label, dfsan_label src_label,
    dfsan_label *ret_label, dfsan_origin dest_origin, dfsan_origin src_origin,
    dfsan_origin *ret_origin) {
  size_t dest_len = strlen(dest);
  char *ret = strcat(dest, src);
  size_t src_len = strlen(src);
  dfsan_mem_origin_transfer(dest + dest_len, src, src_len);
  dfsan_mem_shadow_transfer(dest + dest_len, src, src_len);
  *ret_label = dest_label;
  *ret_origin = dest_origin;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE char *__dfsw_strncat(
    char *dest, const char *src, size_t num, dfsan_label dest_label,
    dfsan_label src_label, dfsan_label num_label, dfsan_label *ret_label) {
  size_t src_len = strlen(src);
  src_len = src_len < num ? src_len : num;
  size_t dest_len = strlen(dest);

  char *ret = strncat(dest, src, num);
  dfsan_mem_shadow_transfer(dest + dest_len, src, src_len);
  *ret_label = dest_label;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE char *__dfso_strncat(
    char *dest, const char *src, size_t num, dfsan_label dest_label,
    dfsan_label src_label, dfsan_label num_label, dfsan_label *ret_label,
    dfsan_origin dest_origin, dfsan_origin src_origin, dfsan_origin num_origin,
    dfsan_origin *ret_origin) {
  size_t src_len = strlen(src);
  src_len = src_len < num ? src_len : num;
  size_t dest_len = strlen(dest);

  char *ret = strncat(dest, src, num);

  dfsan_mem_origin_transfer(dest + dest_len, src, src_len);
  dfsan_mem_shadow_transfer(dest + dest_len, src, src_len);
  *ret_label = dest_label;
  *ret_origin = dest_origin;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE char *
__dfsw_strdup(const char *s, dfsan_label s_label, dfsan_label *ret_label) {
  size_t len = strlen(s);
  void *p = malloc(len+1);
  dfsan_memcpy(p, s, len+1);
  if (__dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_strdup(my_id, (uptr)s, len, (uptr)p);
  }
  *ret_label = 0;
  return static_cast<char *>(p);
}

SANITIZER_INTERFACE_ATTRIBUTE char *__dfso_strdup(const char *s,
                                                  dfsan_label s_label,
                                                  dfsan_label *ret_label,
                                                  dfsan_origin s_origin,
                                                  dfsan_origin *ret_origin) {
  size_t len = strlen(s);
  void *p = malloc(len + 1);
  dfsan_memcpy_with_origin(p, s, len + 1);
  if (__dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_strdup(my_id, (uptr)s, len, (uptr)p);
  }
  *ret_label = 0;
  return static_cast<char *>(p);
}

SANITIZER_INTERFACE_ATTRIBUTE char *
__dfsw_strncpy(char *s1, const char *s2, size_t n, dfsan_label s1_label,
               dfsan_label s2_label, dfsan_label n_label,
               dfsan_label *ret_label) {
  size_t len = strlen(s2);

  // Log before the actual strncpy happens so that in case of a crash
  // (i.e. we're targeting this strncpy call) we still get a sink.
  // This assumes that strncpy will not fail. According to the man
  // page strncpy can't really fail so it should be okay?
  if (__dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_strncpy(my_id, (uptr)s1, 0, (uptr)s2, 1, len, n, 2, n_label);
  }

  if (len < n) {
    dfsan_memcpy(s1, s2, len+1);
    dfsan_memset(s1+len+1, 0, 0, n-len-1);
  } else {
    dfsan_memcpy(s1, s2, n);
  }

  *ret_label = s1_label;
  return s1;
}

SANITIZER_INTERFACE_ATTRIBUTE char *__dfso_strncpy(
    char *s1, const char *s2, size_t n, dfsan_label s1_label,
    dfsan_label s2_label, dfsan_label n_label, dfsan_label *ret_label,
    dfsan_origin s1_origin, dfsan_origin s2_origin, dfsan_origin n_origin,
    dfsan_origin *ret_origin) {
  size_t len = strlen(s2);

  // Log before the actual strncpy happens so that in case of a crash
  // (i.e. we're targeting this strncpy call) we still get a sink.
  // This assumes that strncpy will not fail. According to the man
  // page strncpy can't really fail so it should be okay?
  if (__dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_strncpy(my_id, (uptr)s1, 0, (uptr)s2, 1, len, n, 2, n_label);
  }

  if (len < n) {
    dfsan_memcpy_with_origin(s1, s2, len + 1);
    dfsan_memset_with_origin(s1 + len + 1, 0, 0, 0, n - len - 1);
  } else {
    dfsan_memcpy_with_origin(s1, s2, n);
  }

  *ret_label = s1_label;
  *ret_origin = s1_origin;
  return s1;
}

SANITIZER_INTERFACE_ATTRIBUTE ssize_t
__dfsw_pread(int fd, void *buf, size_t count, off_t offset,
             dfsan_label fd_label, dfsan_label buf_label,
             dfsan_label count_label, dfsan_label offset_label,
             dfsan_label *ret_label) {
  ssize_t ret = pread(fd, buf, count, offset);
  if (ret > 0) {
    dfsan_set_label(0, buf, ret);
    __dfsan::dfsan_relabel_file_read(fd, (u64)offset, buf, ret);
  }
  *ret_label = 0;
  return ret;
}

#define read_done(safe_buffer, orig_buffer, len) do {                          \
  memcpy(orig_buffer, safe_buffer, len);                                       \
  free(safe_buffer);                                                           \
} while (0)

SANITIZER_INTERFACE_ATTRIBUTE ssize_t __dfso_pread(
    int fd, void *buf, size_t count, off_t offset, dfsan_label fd_label,
    dfsan_label buf_label, dfsan_label count_label, dfsan_label offset_label,
    dfsan_label *ret_label, dfsan_origin fd_origin, dfsan_origin buf_origin,
    dfsan_origin count_origin, dfsan_label offset_origin,
    dfsan_origin *ret_origin) {
  return __dfsw_pread(fd, buf, count, offset, fd_label, buf_label, count_label,
                      offset_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE ssize_t
__dfsw_read(int fd, void *buf, size_t count,
             dfsan_label fd_label, dfsan_label buf_label,
             dfsan_label count_label,
             dfsan_label *ret_label) {

  // The return value is the length of the data received. We don't taint that.
  *ret_label = 0;

  off64_t offset = 0;
  bool is_socket = false;
  // Position before the read, for the file round-trip relabel below.
  off64_t pos_before = lseek64(fd, 0, SEEK_CUR);

  bool introduce_taint = __dfsan::should_introduce_taint("read");
  if (introduce_taint) {
    // Get the offset for the file before we do the read. If that fails
    // and errno is ESPIPE that means the fd is a pipe/fifo/socket. Check
    // to see if we're tracking that socket and if so get its offset from
    // our internal table. Otherwise don't log the read.
    offset = lseek64(fd, 0, SEEK_CUR);
    if (offset == -1 && errno == ESPIPE) {
      is_socket = true;
      offset = dfsan_log_fd_get_offset(fd);
    }
    if (offset == -1) {
      introduce_taint = false;
    }
  }

  void *safe_buffer = dfsan_get_safe_input_buffer(count);
  if (!safe_buffer) {
    Die();
  }

  ssize_t ret = read(fd, safe_buffer, count);
  if (ret == -1) {
    free(safe_buffer);
  return ret;
  }

  // Sometimes we are only interested in remote inputs,
  // so don't add taint from non-remote sources
  // This is an issue because asterisk creates huge logs
  // (with over 10,000 sinks),
  // that are very slow to parse. We can get around this
  // by only tainting the inputs we are intrested in
  // We could also have a list of "bad_files" that
  // we don't taint input from
  // in the case of Asterisk, I believe it would be
  // /usr/share/zoneinfo/posixrules
  if (!introduce_taint ||
      (!is_socket && flags().read_only_taint_sockets)) {
    dfsan_set_label(0, buf, ret);
    if (ret > 0 && pos_before >= 0)
      __dfsan::dfsan_relabel_file_read(fd, (u64)pos_before, buf, ret);
    read_done(safe_buffer, buf, ret);
    return ret;
  }

  if (is_socket) {
    // Update the offset for the socket in our internal table
    dfsan_log_fd_set_offset(fd, offset + ret);
  }

  // At this point it should be safe to convert the signed offset to be
  // unsigned so we don't end up mixing signed and unsigned in the
  // computations below.
  uptr curr_offset = (uptr) offset;

  dfsan_label label = read_label;

  __dfsan::dfsan_taint_input_range((uptr) buf, ret, curr_offset, label);

  if (count_label || buf_label) {
    u64 my_id = __dfsan_op_id_tls;

    dfsan_log_input_fn(my_id, 2, ret, 1, (uptr) buf,
                       count_label, buf_label);
  }

  read_done(safe_buffer, buf, ret);
  return ret;
}

#undef read_done

SANITIZER_INTERFACE_ATTRIBUTE ssize_t __dfso_read(
    int fd, void *buf, size_t count, dfsan_label fd_label,
    dfsan_label buf_label, dfsan_label count_label, dfsan_label *ret_label,
    dfsan_origin fd_origin, dfsan_origin buf_origin, dfsan_origin count_origin,
    dfsan_origin *ret_origin) {
  return __dfsw_read(fd, buf, count, fd_label, buf_label, count_label,
                     ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_clock_gettime(clockid_t clk_id,
                                                       struct timespec *tp,
                                                       dfsan_label clk_id_label,
                                                       dfsan_label tp_label,
                                                       dfsan_label *ret_label) {
  int ret = clock_gettime(clk_id, tp);
  if (ret == 0)
    dfsan_set_label(0, tp, sizeof(struct timespec));
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_clock_gettime(
    clockid_t clk_id, struct timespec *tp, dfsan_label clk_id_label,
    dfsan_label tp_label, dfsan_label *ret_label, dfsan_origin clk_id_origin,
    dfsan_origin tp_origin, dfsan_origin *ret_origin) {
  return __dfsw_clock_gettime(clk_id, tp, clk_id_label, tp_label, ret_label);
}

static void dfsan_set_zero_label(const void *ptr, uptr size) {
  dfsan_set_label(0, const_cast<void *>(ptr), size);
}

// dlopen() ultimately calls mmap() down inside the loader, which generally
// doesn't participate in dynamic symbol resolution.  Therefore we won't
// intercept its calls to mmap, and we have to hook it here.
SANITIZER_INTERFACE_ATTRIBUTE void *
__dfsw_dlopen(const char *filename, int flag, dfsan_label filename_label,
              dfsan_label flag_label, dfsan_label *ret_label) {
  void *handle = dlopen(filename, flag);
  link_map *map = GET_LINK_MAP_BY_DLOPEN_HANDLE(handle);
  if (filename && map)
    ForEachMappedRegion(map, dfsan_set_zero_label);
  *ret_label = 0;
  return handle;
}

SANITIZER_INTERFACE_ATTRIBUTE void *__dfso_dlopen(
    const char *filename, int flag, dfsan_label filename_label,
    dfsan_label flag_label, dfsan_label *ret_label,
    dfsan_origin filename_origin, dfsan_origin flag_origin,
    dfsan_origin *ret_origin) {
  return __dfsw_dlopen(filename, flag, filename_label, flag_label, ret_label);
}

static void *DFsanThreadStartFunc(void *arg) {
  DFsanThread *t = (DFsanThread *)arg;
  SetCurrentThread(t);
  t->Init();
  SetSigProcMask(&t->starting_sigset_, nullptr);
  return t->ThreadStart();
}

static int dfsan_pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                                void *start_routine, void *arg,
                                dfsan_label *ret_label,
                                bool track_origins = false) {
  pthread_attr_t myattr;
  if (!attr) {
    pthread_attr_init(&myattr);
    attr = &myattr;
  }

  // Ensure that the thread stack is large enough to hold all TLS data.
  AdjustStackSize((void *)(const_cast<pthread_attr_t *>(attr)));

  DFsanThread *t =
      DFsanThread::Create((thread_callback_t)start_routine, arg, track_origins);
  ScopedBlockSignals block(&t->starting_sigset_);
  int res = pthread_create(thread, attr, DFsanThreadStartFunc, t);

  if (attr == &myattr)
    pthread_attr_destroy(&myattr);
  *ret_label = 0;
  return res;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_pthread_create(
    pthread_t *thread, const pthread_attr_t *attr, void *start_routine,
    void *arg, dfsan_label thread_label, dfsan_label attr_label,
    dfsan_label start_routine_label, dfsan_label arg_label,
    dfsan_label *ret_label) {
  return dfsan_pthread_create(thread, attr, start_routine, arg, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_pthread_create(
    pthread_t *thread, const pthread_attr_t *attr, void *start_routine,
    void *arg, dfsan_label thread_label, dfsan_label attr_label,
    dfsan_label start_routine_label, dfsan_label arg_label,
    dfsan_label *ret_label, dfsan_origin thread_origin,
    dfsan_origin attr_origin, dfsan_origin start_routine_origin,
    dfsan_origin arg_origin, dfsan_origin *ret_origin) {
  return dfsan_pthread_create(thread, attr, start_routine, arg, ret_label,
                              true);
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_pthread_join(pthread_t thread,
                                                      void **retval,
                                                      dfsan_label thread_label,
                                                      dfsan_label retval_label,
                                                      dfsan_label *ret_label) {
  int ret = pthread_join(thread, retval);
  if (ret == 0 && retval)
    dfsan_set_label(0, retval, sizeof(*retval));
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_pthread_join(
    pthread_t thread, void **retval, dfsan_label thread_label,
    dfsan_label retval_label, dfsan_label *ret_label,
    dfsan_origin thread_origin, dfsan_origin retval_origin,
    dfsan_origin *ret_origin) {
  return __dfsw_pthread_join(thread, retval, thread_label, retval_label,
                             ret_label);
}

struct dl_iterate_phdr_info {
  int (*callback)(struct dl_phdr_info *info, size_t size, void *data);
  void *data;
};

int dl_iterate_phdr_cb(struct dl_phdr_info *info, size_t size, void *data) {
  dl_iterate_phdr_info *dipi = (dl_iterate_phdr_info *)data;
  dfsan_set_label(0, *info);
  dfsan_set_label(0, const_cast<char *>(info->dlpi_name),
                  strlen(info->dlpi_name) + 1);
  dfsan_set_label(
      0, const_cast<char *>(reinterpret_cast<const char *>(info->dlpi_phdr)),
      sizeof(*info->dlpi_phdr) * info->dlpi_phnum);

  dfsan_clear_thread_local_state();
  return dipi->callback(info, size, dipi->data);
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_dl_iterate_phdr(
    int (*callback)(struct dl_phdr_info *info, size_t size, void *data),
    void *data, dfsan_label callback_label, dfsan_label data_label,
    dfsan_label *ret_label) {
  dl_iterate_phdr_info dipi = {callback, data};
  *ret_label = 0;
  return dl_iterate_phdr(dl_iterate_phdr_cb, &dipi);
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_dl_iterate_phdr(
    int (*callback)(struct dl_phdr_info *info, size_t size, void *data),
    void *data, dfsan_label callback_label, dfsan_label data_label,
    dfsan_label *ret_label, dfsan_origin callback_origin,
    dfsan_origin data_origin, dfsan_origin *ret_origin) {
  dl_iterate_phdr_info dipi = {callback, data};
  *ret_label = 0;
  return dl_iterate_phdr(dl_iterate_phdr_cb, &dipi);
}

// This function is only available for glibc 2.27 or newer.  Mark it weak so
// linking succeeds with older glibcs.
SANITIZER_WEAK_ATTRIBUTE void _dl_get_tls_static_info(size_t *sizep,
                                                      size_t *alignp);

SANITIZER_INTERFACE_ATTRIBUTE void __dfsw__dl_get_tls_static_info(
    size_t *sizep, size_t *alignp, dfsan_label sizep_label,
    dfsan_label alignp_label) {
  assert(_dl_get_tls_static_info);
  _dl_get_tls_static_info(sizep, alignp);
  dfsan_set_label(0, sizep, sizeof(*sizep));
  dfsan_set_label(0, alignp, sizeof(*alignp));
}

SANITIZER_INTERFACE_ATTRIBUTE void __dfso__dl_get_tls_static_info(
    size_t *sizep, size_t *alignp, dfsan_label sizep_label,
    dfsan_label alignp_label, dfsan_origin sizep_origin,
    dfsan_origin alignp_origin) {
  __dfsw__dl_get_tls_static_info(sizep, alignp, sizep_label, alignp_label);
}

SANITIZER_INTERFACE_ATTRIBUTE
char *__dfsw_ctime_r(const time_t *timep, char *buf, dfsan_label timep_label,
                     dfsan_label buf_label, dfsan_label *ret_label) {
  char *ret = ctime_r(timep, buf);
  if (ret) {
    if (__dfsan::should_log()) {
      REPORT_NO_LOGGING_SUPPORT("ctime_r");
      dfsan_set_label(0, buf, strlen(buf) + 1);
      *ret_label = 0;
    } else {
      dfsan_set_label(dfsan_read_label(timep, sizeof(time_t)), buf,
                      strlen(buf) + 1);
      *ret_label = buf_label;
    }
  } else {
    *ret_label = 0;
  }
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
char *__dfso_ctime_r(const time_t *timep, char *buf, dfsan_label timep_label,
                     dfsan_label buf_label, dfsan_label *ret_label,
                     dfsan_origin timep_origin, dfsan_origin buf_origin,
                     dfsan_origin *ret_origin) {
  char *ret = ctime_r(timep, buf);
  if (ret) {
      if (__dfsan::should_log()) {
      REPORT_NO_LOGGING_SUPPORT("ctime_r");
      dfsan_set_label(0, buf, strlen(buf) + 1);
      *ret_label = 0;
    } else {
      dfsan_set_label_origin(
          dfsan_read_label(timep, sizeof(time_t)),
          dfsan_read_origin_of_first_taint(timep, sizeof(time_t)), buf,
          strlen(buf) + 1);
      *ret_label = buf_label;
      *ret_origin = buf_origin;
    }
  } else {
    *ret_label = 0;
  }
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
char *__dfsw_fgets(char *s, int size, FILE *stream, dfsan_label s_label,
                   dfsan_label size_label, dfsan_label stream_label,
                   dfsan_label *ret_label) {
  if (!should_log()) {
    char *ret = fgets(s, size, stream);
    if (ret) {
      dfsan_set_label(0, ret, strlen(ret) + 1);
      *ret_label = s_label;
    } else {
      *ret_label = 0;
    }
    return ret;
  }

  off64_t offset = ftello(stream);
  char *ret = fgets(s, size, stream);
  *ret_label = 0;
  if (offset == -1)
    return ret;

  u64 my_id = __dfsan_op_id_tls;
  *ret_label = fread_label;
  __dfsan::dfsan_log_fgets(my_id, (u64)stream, (u64)offset);

  if (ret) {
    size_t bytes_read = strlen(ret);
    dfsan_set_label(0, ret, bytes_read + 1);
    __dfsan::dfsan_taint_input_range((uptr)s, bytes_read, (uptr)offset,
                                    fread_label);
  }

  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
char *__dfso_fgets(char *s, int size, FILE *stream, dfsan_label s_label,
                   dfsan_label size_label, dfsan_label stream_label,
                   dfsan_label *ret_label, dfsan_origin s_origin,
                   dfsan_origin size_origin, dfsan_origin stream_origin,
                   dfsan_origin *ret_origin) {
  char *ret = __dfsw_fgets(s, size, stream, s_label, size_label, stream_label,
                           ret_label);
  if (ret)
    *ret_origin = s_origin;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
char *__dfsw_getcwd(char *buf, size_t size, dfsan_label buf_label,
                    dfsan_label size_label, dfsan_label *ret_label) {
  char *ret = getcwd(buf, size);
  if (ret) {
    dfsan_set_label(0, ret, strlen(ret) + 1);
    if (__dfsan::should_log()) {
      REPORT_NO_LOGGING_SUPPORT("getcwd");
      *ret_label = 0;
    } else {
      *ret_label = buf_label;
    }
  } else {
    *ret_label = 0;
  }
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
char *__dfso_getcwd(char *buf, size_t size, dfsan_label buf_label,
                    dfsan_label size_label, dfsan_label *ret_label,
                    dfsan_origin buf_origin, dfsan_origin size_origin,
                    dfsan_origin *ret_origin) {
  char *ret = __dfsw_getcwd(buf, size, buf_label, size_label, ret_label);
  if (ret)
    *ret_origin = buf_origin;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
char *__dfsw_get_current_dir_name(dfsan_label *ret_label) {
  char *ret = get_current_dir_name();
  if (ret)
    dfsan_set_label(0, ret, strlen(ret) + 1);
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
char *__dfso_get_current_dir_name(dfsan_label *ret_label,
                                  dfsan_origin *ret_origin) {
  return __dfsw_get_current_dir_name(ret_label);
}

// This function is only available for glibc 2.25 or newer.  Mark it weak so
// linking succeeds with older glibcs.
SANITIZER_WEAK_ATTRIBUTE int getentropy(void *buffer, size_t length);

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_getentropy(void *buffer, size_t length,
                                                    dfsan_label buffer_label,
                                                    dfsan_label length_label,
                                                    dfsan_label *ret_label) {
  int ret = getentropy(buffer, length);
  if (ret == 0) {
    dfsan_set_label(0, buffer, length);
  }
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_getentropy(void *buffer, size_t length,
                                                    dfsan_label buffer_label,
                                                    dfsan_label length_label,
                                                    dfsan_label *ret_label,
                                                    dfsan_origin buffer_origin,
                                                    dfsan_origin length_origin,
                                                    dfsan_origin *ret_origin) {
  return __dfsw_getentropy(buffer, length, buffer_label, length_label,
                           ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_gethostname(char *name, size_t len, dfsan_label name_label,
                       dfsan_label len_label, dfsan_label *ret_label) {
  int ret = gethostname(name, len);
  if (ret == 0) {
    dfsan_set_label(0, name, strlen(name) + 1);
  }
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_gethostname(char *name, size_t len, dfsan_label name_label,
                       dfsan_label len_label, dfsan_label *ret_label,
                       dfsan_origin name_origin, dfsan_origin len_origin,
                       dfsan_label *ret_origin) {
  return __dfsw_gethostname(name, len, name_label, len_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_getrlimit(int resource, struct rlimit *rlim,
                     dfsan_label resource_label, dfsan_label rlim_label,
                     dfsan_label *ret_label) {
  int ret = getrlimit(resource, rlim);
  if (ret == 0) {
    dfsan_set_label(0, rlim, sizeof(struct rlimit));
  }
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_getrlimit(int resource, struct rlimit *rlim,
                     dfsan_label resource_label, dfsan_label rlim_label,
                     dfsan_label *ret_label, dfsan_origin resource_origin,
                     dfsan_origin rlim_origin, dfsan_origin *ret_origin) {
  return __dfsw_getrlimit(resource, rlim, resource_label, rlim_label,
                          ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_getrusage(int who, struct rusage *usage, dfsan_label who_label,
                     dfsan_label usage_label, dfsan_label *ret_label) {
  int ret = getrusage(who, usage);
  if (ret == 0) {
    dfsan_set_label(0, usage, sizeof(struct rusage));
  }
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_getrusage(int who, struct rusage *usage, dfsan_label who_label,
                     dfsan_label usage_label, dfsan_label *ret_label,
                     dfsan_origin who_origin, dfsan_origin usage_origin,
                     dfsan_label *ret_origin) {
  return __dfsw_getrusage(who, usage, who_label, usage_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE
char *__dfsw_strcpy(char *dest, const char *src, dfsan_label dst_label,
                    dfsan_label src_label, dfsan_label *ret_label) {
  // Log before the actual strcpy happens so that in case of a crash
  // (i.e. we're targeting this strcpy call) we still get a sink.
  // This assumes that strcpy will not fail. According to the man
  // page strcpy can't really fail so it should be okay?
  if (__dfsan::should_log()) {
    // XXX: Consider only logging if the data is tainted. We can use
    // dfsan_is_labeled() to do this. Same applies to memcpy & friends.
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_strcpy(my_id, (uptr)dest, 0, (uptr)src, 1, strlen(src));
  }

  char *ret = strcpy(dest, src);
  if (ret) {
    dfsan_mem_shadow_transfer(dest, src, strlen(src) + 1);
  }
  *ret_label = dst_label;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
char *__dfso_strcpy(char *dest, const char *src, dfsan_label dst_label,
                    dfsan_label src_label, dfsan_label *ret_label,
                    dfsan_origin dst_origin, dfsan_origin src_origin,
                    dfsan_origin *ret_origin) {
  if (__dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_strcpy(my_id, (uptr)dest, 0, (uptr)src, 1, strlen(src));
  }
  char *ret = strcpy(dest, src);
  if (ret) {
    size_t str_len = strlen(src) + 1;
    dfsan_mem_origin_transfer(dest, src, str_len);
    dfsan_mem_shadow_transfer(dest, src, str_len);
  }
  *ret_label = dst_label;
  *ret_origin = dst_origin;
  return ret;
}
}

template <typename Fn>
static ALWAYS_INLINE auto dfsan_strtol_impl(
    Fn real, const char *nptr, char **endptr, int base,
    char **tmp_endptr) -> decltype(real(nullptr, nullptr, 0)) {
  assert(tmp_endptr);
  auto ret = real(nptr, tmp_endptr, base);
  if (endptr)
    *endptr = *tmp_endptr;
  return ret;
}

extern "C" {
static void dfsan_strtolong_label(const char *nptr, const char *tmp_endptr,
                                  dfsan_label base_label,
                                  dfsan_label *ret_label) {
  if (__dfsan::should_log()) {
    REPORT_NO_LOGGING_SUPPORT("strtol");
    *ret_label = 0;
  } else if (tmp_endptr > nptr) {
    // If *tmp_endptr is '\0' include its label as well.
    *ret_label = dfsan_union(
        base_label,
        dfsan_read_label(nptr, tmp_endptr - nptr + (*tmp_endptr ? 0 : 1)));
  } else {
    *ret_label = 0;
  }
}

static void dfsan_strtolong_origin(const char *nptr, const char *tmp_endptr,
                                   dfsan_label base_label,
                                   dfsan_label *ret_label,
                                   dfsan_origin base_origin,
                                   dfsan_origin *ret_origin) {
  if (tmp_endptr > nptr) {
    // When multiple inputs are tainted, we propagate one of its origins.
    // Because checking if base_label is tainted does not need additional
    // computation, we prefer to propagating base_origin.
    *ret_origin = base_label
                      ? base_origin
                      : dfsan_read_origin_of_first_taint(
                            nptr, tmp_endptr - nptr + (*tmp_endptr ? 0 : 1));
  }
}

static double dfsan_strtod(const char *nptr, char **endptr, char **tmp_endptr) {
  assert(tmp_endptr);
  double ret = strtod(nptr, tmp_endptr);
  if (endptr)
    *endptr = *tmp_endptr;
  return ret;
}

static void dfsan_strtod_label(const char *nptr, const char *tmp_endptr,
                               dfsan_label *ret_label) {
  if (__dfsan::should_log()) {
    REPORT_NO_LOGGING_SUPPORT("strtod");
    *ret_label = 0;
  } else if (tmp_endptr > nptr) {
    // If *tmp_endptr is '\0' include its label as well.
    *ret_label = dfsan_read_label(
        nptr,
        tmp_endptr - nptr + (*tmp_endptr ? 0 : 1));
  } else {
    *ret_label = 0;
  }
}

SANITIZER_INTERFACE_ATTRIBUTE
double __dfsw_strtod(const char *nptr, char **endptr, dfsan_label nptr_label,
                     dfsan_label endptr_label, dfsan_label *ret_label) {
  char *tmp_endptr;
  double ret = dfsan_strtod(nptr, endptr, &tmp_endptr);
  dfsan_strtod_label(nptr, tmp_endptr, ret_label);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
double __dfso_strtod(const char *nptr, char **endptr, dfsan_label nptr_label,
                     dfsan_label endptr_label, dfsan_label *ret_label,
                     dfsan_origin nptr_origin, dfsan_origin endptr_origin,
                     dfsan_origin *ret_origin) {
  char *tmp_endptr;
  double ret = dfsan_strtod(nptr, endptr, &tmp_endptr);
  dfsan_strtod_label(nptr, tmp_endptr, ret_label);
  if (tmp_endptr > nptr) {
    // If *tmp_endptr is '\0' include its label as well.
    *ret_origin = dfsan_read_origin_of_first_taint(
        nptr, tmp_endptr - nptr + (*tmp_endptr ? 0 : 1));
  } else {
    *ret_origin = 0;
  }
  return ret;
}

WRAPPER_ALIAS(__isoc23_strtod, strtod)

#define WRAPPER_STRTO(ret_type, fun)                                     \
  SANITIZER_INTERFACE_ATTRIBUTE ret_type __dfsw_##fun(                   \
      const char *nptr, char **endptr, int base, dfsan_label nptr_label, \
      dfsan_label endptr_label, dfsan_label base_label,                  \
      dfsan_label *ret_label) {                                          \
    char *tmp_endptr;                                                    \
    auto ret = dfsan_strtol_impl(fun, nptr, endptr, base, &tmp_endptr);  \
    dfsan_strtolong_label(nptr, tmp_endptr, base_label, ret_label);      \
    return ret;                                                          \
  }                                                                      \
  SANITIZER_INTERFACE_ATTRIBUTE ret_type __dfso_##fun(                   \
      const char *nptr, char **endptr, int base, dfsan_label nptr_label, \
      dfsan_label endptr_label, dfsan_label base_label,                  \
      dfsan_label *ret_label, dfsan_origin nptr_origin,                  \
      dfsan_origin endptr_origin, dfsan_origin base_origin,              \
      dfsan_origin *ret_origin) {                                        \
    char *tmp_endptr;                                                    \
    auto ret = dfsan_strtol_impl(fun, nptr, endptr, base, &tmp_endptr);  \
    dfsan_strtolong_label(nptr, tmp_endptr, base_label, ret_label);      \
    dfsan_strtolong_origin(nptr, tmp_endptr, base_label, ret_label,      \
                           base_origin, ret_origin);                     \
    return ret;                                                          \
  }

WRAPPER_STRTO(long, strtol)
WRAPPER_STRTO(long long, strtoll)
WRAPPER_STRTO(unsigned long, strtoul)
WRAPPER_STRTO(unsigned long long, strtoull)
WRAPPER_ALIAS(__isoc23_strtol, strtol)
WRAPPER_ALIAS(__isoc23_strtoll, strtoll)
WRAPPER_ALIAS(__isoc23_strtoul, strtoul)
WRAPPER_ALIAS(__isoc23_strtoull, strtoull)

SANITIZER_INTERFACE_ATTRIBUTE
time_t __dfsw_time(time_t *t, dfsan_label t_label, dfsan_label *ret_label) {
  time_t ret = time(t);
  if (ret != (time_t) -1 && t) {
    dfsan_set_label(0, t, sizeof(time_t));
  }
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
time_t __dfso_time(time_t *t, dfsan_label t_label, dfsan_label *ret_label,
                   dfsan_origin t_origin, dfsan_origin *ret_origin) {
  return __dfsw_time(t, t_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_wait(int *status, dfsan_label status_label, dfsan_label *ret_label) {
  int ret = wait(status);
  dfsan_set_label(0, status, sizeof(int));
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_wait(int *status, dfsan_label status_label,
                dfsan_origin status_origin, dfsan_origin *ret_origin) {
  return wait(status);
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_inet_pton(int af, const char *src, void *dst, dfsan_label af_label,
                     dfsan_label src_label, dfsan_label dst_label,
                     dfsan_label *ret_label) {
  int ret = inet_pton(af, src, dst);
  if (ret == 1) {
    dfsan_set_label(dfsan_read_label(src, strlen(src) + 1), dst,
                    af == AF_INET ? sizeof(struct in_addr) : sizeof(in6_addr));
  }
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_inet_pton(int af, const char *src, void *dst, dfsan_label af_label,
                     dfsan_label src_label, dfsan_label dst_label,
                     dfsan_label *ret_label, dfsan_origin af_origin,
                     dfsan_origin src_origin, dfsan_origin dst_origin,
                     dfsan_origin *ret_origin) {
  int ret = inet_pton(af, src, dst);
  if (ret == 1) {
    int src_len = strlen(src) + 1;
    dfsan_set_label_origin(
        dfsan_read_label(src, src_len),
        dfsan_read_origin_of_first_taint(src, src_len), dst,
        af == AF_INET ? sizeof(struct in_addr) : sizeof(in6_addr));
  }
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
struct tm *__dfsw_localtime_r(const time_t *timep, struct tm *result,
                              dfsan_label timep_label, dfsan_label result_label,
                              dfsan_label *ret_label) {
  struct tm *ret = localtime_r(timep, result);
  if (ret) {
    if (__dfsan::should_log()) {
      REPORT_NO_LOGGING_SUPPORT("localtime_r");
      dfsan_set_label(0, result, sizeof(struct tm));
      *ret_label = 0;
    } else {
      dfsan_set_label(dfsan_read_label(timep, sizeof(time_t)), result,
                      sizeof(struct tm));
      *ret_label = result_label;
    }
  } else {
    *ret_label = 0;
  }
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
struct tm *__dfso_localtime_r(const time_t *timep, struct tm *result,
                              dfsan_label timep_label, dfsan_label result_label,
                              dfsan_label *ret_label, dfsan_origin timep_origin,
                              dfsan_origin result_origin,
                              dfsan_origin *ret_origin) {
  struct tm *ret = localtime_r(timep, result);
  if (ret) {
    if (__dfsan::should_log()) {
      REPORT_NO_LOGGING_SUPPORT("localtime_r");
      dfsan_set_label(0, result, sizeof(struct tm));
      *ret_label = 0;
    } else {
      dfsan_set_label_origin(
          dfsan_read_label(timep, sizeof(time_t)),
          dfsan_read_origin_of_first_taint(timep, sizeof(time_t)), result,
          sizeof(struct tm));
      *ret_label = result_label;
      *ret_origin = result_origin;
    }
  } else {
    *ret_label = 0;
  }
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_getpwuid_r(id_t uid, struct passwd *pwd,
                      char *buf, size_t buflen, struct passwd **result,
                      dfsan_label uid_label, dfsan_label pwd_label,
                      dfsan_label buf_label, dfsan_label buflen_label,
                      dfsan_label result_label, dfsan_label *ret_label) {
  // Store the data in pwd, the strings referenced from pwd in buf, and the
  // address of pwd in *result.  On failure, NULL is stored in *result.
  int ret = getpwuid_r(uid, pwd, buf, buflen, result);
  if (ret == 0) {
    dfsan_set_label(0, pwd, sizeof(struct passwd));
    dfsan_set_label(0, buf, strlen(buf) + 1);
  }
  *ret_label = 0;
  dfsan_set_label(0, result, sizeof(struct passwd*));
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_getpwuid_r(id_t uid, struct passwd *pwd, char *buf, size_t buflen,
                      struct passwd **result, dfsan_label uid_label,
                      dfsan_label pwd_label, dfsan_label buf_label,
                      dfsan_label buflen_label, dfsan_label result_label,
                      dfsan_label *ret_label, dfsan_origin uid_origin,
                      dfsan_origin pwd_origin, dfsan_origin buf_origin,
                      dfsan_origin buflen_origin, dfsan_origin result_origin,
                      dfsan_origin *ret_origin) {
  return __dfsw_getpwuid_r(uid, pwd, buf, buflen, result, uid_label, pwd_label,
                           buf_label, buflen_label, result_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_epoll_wait(int epfd, struct epoll_event *events, int maxevents,
                      int timeout, dfsan_label epfd_label,
                      dfsan_label events_label, dfsan_label maxevents_label,
                      dfsan_label timeout_label, dfsan_label *ret_label) {
  int ret = epoll_wait(epfd, events, maxevents, timeout);
  if (ret > 0)
    dfsan_set_label(0, events, ret * sizeof(*events));
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_epoll_wait(int epfd, struct epoll_event *events, int maxevents,
                      int timeout, dfsan_label epfd_label,
                      dfsan_label events_label, dfsan_label maxevents_label,
                      dfsan_label timeout_label, dfsan_label *ret_label,
                      dfsan_origin epfd_origin, dfsan_origin events_origin,
                      dfsan_origin maxevents_origin,
                      dfsan_origin timeout_origin, dfsan_origin *ret_origin) {
  return __dfsw_epoll_wait(epfd, events, maxevents, timeout, epfd_label,
                           events_label, maxevents_label, timeout_label,
                           ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_poll(struct pollfd *fds, nfds_t nfds, int timeout,
                dfsan_label dfs_label, dfsan_label nfds_label,
                dfsan_label timeout_label, dfsan_label *ret_label) {
  int ret = poll(fds, nfds, timeout);
  if (ret >= 0) {
    for (; nfds > 0; --nfds) {
      dfsan_set_label(0, &fds[nfds - 1].revents, sizeof(fds[nfds - 1].revents));
    }
  }
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_poll(struct pollfd *fds, nfds_t nfds, int timeout,
                dfsan_label dfs_label, dfsan_label nfds_label,
                dfsan_label timeout_label, dfsan_label *ret_label,
                dfsan_origin dfs_origin, dfsan_origin nfds_origin,
                dfsan_origin timeout_origin, dfsan_origin *ret_origin) {
  return __dfsw_poll(fds, nfds, timeout, dfs_label, nfds_label, timeout_label,
                     ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_select(int nfds, fd_set *readfds, fd_set *writefds,
                  fd_set *exceptfds, struct timeval *timeout,
                  dfsan_label nfds_label, dfsan_label readfds_label,
                  dfsan_label writefds_label, dfsan_label exceptfds_label,
                  dfsan_label timeout_label, dfsan_label *ret_label) {
  int ret = select(nfds, readfds, writefds, exceptfds, timeout);
  // Clear everything (also on error) since their content is either set or
  // undefined.
  if (readfds) {
    dfsan_set_label(0, readfds, sizeof(fd_set));
  }
  if (writefds) {
    dfsan_set_label(0, writefds, sizeof(fd_set));
  }
  if (exceptfds) {
    dfsan_set_label(0, exceptfds, sizeof(fd_set));
  }
  if (timeout) {
    dfsan_set_label(0, timeout, sizeof(struct timeval));
  }
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_select(int nfds, fd_set *readfds, fd_set *writefds,
                  fd_set *exceptfds, struct timeval *timeout,
                  dfsan_label nfds_label, dfsan_label readfds_label,
                  dfsan_label writefds_label, dfsan_label exceptfds_label,
                  dfsan_label timeout_label, dfsan_label *ret_label,
                  dfsan_origin nfds_origin, dfsan_origin readfds_origin,
                  dfsan_origin writefds_origin, dfsan_origin exceptfds_origin,
                  dfsan_origin timeout_origin, dfsan_origin *ret_origin) {
  return __dfsw_select(nfds, readfds, writefds, exceptfds, timeout, nfds_label,
                       readfds_label, writefds_label, exceptfds_label,
                       timeout_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_sched_getaffinity(pid_t pid, size_t cpusetsize, cpu_set_t *mask,
                             dfsan_label pid_label,
                             dfsan_label cpusetsize_label,
                             dfsan_label mask_label, dfsan_label *ret_label) {
  int ret = sched_getaffinity(pid, cpusetsize, mask);
  if (ret == 0) {
    dfsan_set_label(0, mask, cpusetsize);
  }
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_sched_getaffinity(pid_t pid, size_t cpusetsize, cpu_set_t *mask,
                             dfsan_label pid_label,
                             dfsan_label cpusetsize_label,
                             dfsan_label mask_label, dfsan_label *ret_label,
                             dfsan_origin pid_origin,
                             dfsan_origin cpusetsize_origin,
                             dfsan_origin mask_origin,
                             dfsan_origin *ret_origin) {
  return __dfsw_sched_getaffinity(pid, cpusetsize, mask, pid_label,
                                  cpusetsize_label, mask_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_sigemptyset(sigset_t *set, dfsan_label set_label,
                       dfsan_label *ret_label) {
  int ret = sigemptyset(set);
  dfsan_set_label(0, set, sizeof(sigset_t));
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_sigemptyset(sigset_t *set, dfsan_label set_label,
                       dfsan_label *ret_label, dfsan_origin set_origin,
                       dfsan_origin *ret_origin) {
  return __dfsw_sigemptyset(set, set_label, ret_label);
}

class SignalHandlerScope {
 public:
  SignalHandlerScope() {
    if (DFsanThread *t = GetCurrentThread())
      t->EnterSignalHandler();
  }
  ~SignalHandlerScope() {
    if (DFsanThread *t = GetCurrentThread())
      t->LeaveSignalHandler();
  }
};

// Clear DFSan runtime TLS state at the end of a scope.
//
// Implementation must be async-signal-safe and use small data size, because
// instances of this class may live on the signal handler stack.
//
// DFSan uses TLS to pass metadata of arguments and return values. When an
// instrumented function accesses the TLS, if a signal callback happens, and the
// callback calls other instrumented functions with updating the same TLS, the
// TLS is in an inconsistent state after the callback ends. This may cause
// either under-tainting or over-tainting.
//
// The current implementation simply resets TLS at restore. This prevents from
// over-tainting. Although under-tainting may still happen, a taint flow can be
// found eventually if we run a DFSan-instrumented program multiple times. The
// alternative option is saving the entire TLS. However the TLS storage takes
// 2k bytes, and signal calls could be nested. So it does not seem worth.
class ScopedClearThreadLocalState {
 public:
  ScopedClearThreadLocalState() {}
  ~ScopedClearThreadLocalState() { dfsan_clear_thread_local_state(); }
};

// SignalSpinLocker::sigactions_mu guarantees atomicity of sigaction() calls.
const int kMaxSignals = 1024;
static atomic_uintptr_t sigactions[kMaxSignals];

static void SignalHandler(int signo) {
  SignalHandlerScope signal_handler_scope;
  ScopedClearThreadLocalState scoped_clear_tls;

  // Clear shadows for all inputs provided by system.
  dfsan_clear_arg_tls(0, sizeof(dfsan_label));

  typedef void (*signal_cb)(int x);
  signal_cb cb =
      (signal_cb)atomic_load(&sigactions[signo], memory_order_relaxed);
  cb(signo);
}

static void SignalAction(int signo, siginfo_t *si, void *uc) {
  SignalHandlerScope signal_handler_scope;
  ScopedClearThreadLocalState scoped_clear_tls;

  // Clear shadows for all inputs provided by system. Similar to SignalHandler.
  dfsan_clear_arg_tls(0, 3 * sizeof(dfsan_label));
  dfsan_set_label(0, si, sizeof(*si));
  dfsan_set_label(0, uc, sizeof(ucontext_t));

  typedef void (*sigaction_cb)(int, siginfo_t *, void *);
  sigaction_cb cb =
      (sigaction_cb)atomic_load(&sigactions[signo], memory_order_relaxed);
  cb(signo, si, uc);
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_sigaction(int signum, const struct sigaction *act,
                     struct sigaction *oldact, dfsan_label signum_label,
                     dfsan_label act_label, dfsan_label oldact_label,
                     dfsan_label *ret_label) {
  CHECK_LT(signum, kMaxSignals);
  SignalSpinLocker lock;
  uptr old_cb = atomic_load(&sigactions[signum], memory_order_relaxed);
  struct sigaction new_act;
  struct sigaction *pnew_act = act ? &new_act : nullptr;
  if (act) {
    internal_memcpy(pnew_act, act, sizeof(struct sigaction));
    if (pnew_act->sa_flags & SA_SIGINFO) {
      uptr cb = (uptr)(pnew_act->sa_sigaction);
      if (cb != (uptr)SIG_IGN && cb != (uptr)SIG_DFL) {
        atomic_store(&sigactions[signum], cb, memory_order_relaxed);
        pnew_act->sa_sigaction = SignalAction;
      }
    } else {
      uptr cb = (uptr)(pnew_act->sa_handler);
      if (cb != (uptr)SIG_IGN && cb != (uptr)SIG_DFL) {
        atomic_store(&sigactions[signum], cb, memory_order_relaxed);
        pnew_act->sa_handler = SignalHandler;
      }
    }
  }

  int ret = sigaction(signum, pnew_act, oldact);

  if (ret == 0 && oldact) {
    if (oldact->sa_flags & SA_SIGINFO) {
      if (oldact->sa_sigaction == SignalAction)
        oldact->sa_sigaction = (decltype(oldact->sa_sigaction))old_cb;
    } else {
      if (oldact->sa_handler == SignalHandler)
        oldact->sa_handler = (decltype(oldact->sa_handler))old_cb;
    }
  }

  if (oldact) {
    dfsan_set_label(0, oldact, sizeof(struct sigaction));
  }
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_sigaction(int signum, const struct sigaction *act,
                     struct sigaction *oldact, dfsan_label signum_label,
                     dfsan_label act_label, dfsan_label oldact_label,
                     dfsan_label *ret_label, dfsan_origin signum_origin,
                     dfsan_origin act_origin, dfsan_origin oldact_origin,
                     dfsan_origin *ret_origin) {
  return __dfsw_sigaction(signum, act, oldact, signum_label, act_label,
                          oldact_label, ret_label);
}

static sighandler_t dfsan_signal(int signum, sighandler_t handler,
                                 dfsan_label *ret_label) {
  CHECK_LT(signum, kMaxSignals);
  SignalSpinLocker lock;
  uptr old_cb = atomic_load(&sigactions[signum], memory_order_relaxed);
  if (handler != SIG_IGN && handler != SIG_DFL) {
    atomic_store(&sigactions[signum], (uptr)handler, memory_order_relaxed);
    handler = &SignalHandler;
  }

  sighandler_t ret = signal(signum, handler);

  if (ret == SignalHandler)
    ret = (sighandler_t)old_cb;

  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
sighandler_t __dfsw_signal(int signum, sighandler_t handler,
                           dfsan_label signum_label, dfsan_label handler_label,
                           dfsan_label *ret_label) {
  return dfsan_signal(signum, handler, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE
sighandler_t __dfso_signal(int signum, sighandler_t handler,
                           dfsan_label signum_label, dfsan_label handler_label,
                           dfsan_label *ret_label, dfsan_origin signum_origin,
                           dfsan_origin handler_origin,
                           dfsan_origin *ret_origin) {
  return dfsan_signal(signum, handler, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_sigaltstack(const stack_t *ss, stack_t *old_ss, dfsan_label ss_label,
                       dfsan_label old_ss_label, dfsan_label *ret_label) {
  int ret = sigaltstack(ss, old_ss);
  if (ret != -1 && old_ss)
    dfsan_set_label(0, old_ss, sizeof(*old_ss));
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_sigaltstack(const stack_t *ss, stack_t *old_ss, dfsan_label ss_label,
                       dfsan_label old_ss_label, dfsan_label *ret_label,
                       dfsan_origin ss_origin, dfsan_origin old_ss_origin,
                       dfsan_origin *ret_origin) {
  return __dfsw_sigaltstack(ss, old_ss, ss_label, old_ss_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_gettimeofday(struct timeval *tv, struct timezone *tz,
                        dfsan_label tv_label, dfsan_label tz_label,
                        dfsan_label *ret_label) {
  int ret = gettimeofday(tv, tz);
  if (tv) {
    dfsan_set_label(0, tv, sizeof(struct timeval));
  }
  if (tz) {
    dfsan_set_label(0, tz, sizeof(struct timezone));
  }
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_gettimeofday(struct timeval *tv, struct timezone *tz,
                        dfsan_label tv_label, dfsan_label tz_label,
                        dfsan_label *ret_label, dfsan_origin tv_origin,
                        dfsan_origin tz_origin, dfsan_origin *ret_origin) {
  return __dfsw_gettimeofday(tv, tz, tv_label, tz_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE void *__dfsw_memchr(void *s, int c, size_t n,
                                                  dfsan_label s_label,
                                                  dfsan_label c_label,
                                                  dfsan_label n_label,
                                                  dfsan_label *ret_label) {
  void *ret = memchr(s, c, n);
  if (flags().strict_data_dependencies) {
    *ret_label = ret ? s_label : 0;
  } else {
    size_t len =
        ret ? reinterpret_cast<char *>(ret) - reinterpret_cast<char *>(s) + 1
            : n;
    *ret_label =
        dfsan_union(dfsan_read_label(s, len), dfsan_union(s_label, c_label));
  }

  if (*ret_label && should_log()) {
    // Uses dfsan_log_strindexof even though memchr operates on arbitrary
    // memory regions, not just null-terminated strings. The parser handles
    // this via a synthetic BufferOp sized to str_len when the address does
    // not fall in a pre-registered array buffer.
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_strindexof(my_id, 0, (uptr) s, n, 1, (uptr) ret, (uptr) &c);
  }
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE void *__dfso_memchr(
    void *s, int c, size_t n, dfsan_label s_label, dfsan_label c_label,
    dfsan_label n_label, dfsan_label *ret_label, dfsan_origin s_origin,
    dfsan_origin c_origin, dfsan_origin n_origin, dfsan_origin *ret_origin) {
  void *ret = __dfsw_memchr(s, c, n, s_label, c_label, n_label, ret_label);
  if (flags().strict_data_dependencies) {
    if (ret)
      *ret_origin = s_origin;
  } else {
    size_t len =
        ret ? reinterpret_cast<char *>(ret) - reinterpret_cast<char *>(s) + 1
            : n;
    dfsan_origin o = dfsan_read_origin_of_first_taint(s, len);
    *ret_origin = o ? o : (s_label ? s_origin : c_origin);
  }
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE char *__dfsw_strrchr(char *s, int c,
                                                   dfsan_label s_label,
                                                   dfsan_label c_label,
                                                   dfsan_label *ret_label) {
  char *ret = strrchr(s, c);
  if (__dfsan::should_log()) {
    REPORT_NO_LOGGING_SUPPORT("strrchr");
    *ret_label = 0;
  } else if (flags().strict_data_dependencies) {
    *ret_label = ret ? s_label : 0;
  } else {
    *ret_label =
        dfsan_union(dfsan_read_label(s, strlen(s) + 1),
                    dfsan_union(s_label, c_label));
  }

  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE char *__dfso_strrchr(
    char *s, int c, dfsan_label s_label, dfsan_label c_label,
    dfsan_label *ret_label, dfsan_origin s_origin, dfsan_origin c_origin,
    dfsan_origin *ret_origin) {
  char *ret = __dfsw_strrchr(s, c, s_label, c_label, ret_label);
  if (__dfsan::should_log()) {
    REPORT_NO_LOGGING_SUPPORT("strrchr");
    *ret_label = 0;
  } else if (flags().strict_data_dependencies) {
    if (ret)
      *ret_origin = s_origin;
  } else {
    size_t s_len = strlen(s) + 1;
    dfsan_origin o = dfsan_read_origin_of_first_taint(s, s_len);
    *ret_origin = o ? o : (s_label ? s_origin : c_origin);
  }

  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE char *__dfsw_strstr(char *haystack, char *needle,
                                                  dfsan_label haystack_label,
                                                  dfsan_label needle_label,
                                                  dfsan_label *ret_label) {
  char *ret = strstr(haystack, needle);
  if (flags().strict_data_dependencies) {
    *ret_label = ret ? haystack_label : 0;
  } else {
    size_t len = ret ? ret + strlen(needle) - haystack : strlen(haystack) + 1;
    *ret_label =
        dfsan_union(dfsan_read_label(haystack, len),
                    dfsan_union(dfsan_read_label(needle, strlen(needle) + 1),
                                dfsan_union(haystack_label, needle_label)));
  }


  // Only log if the operation is on tainted data
  if (*ret_label && should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_strindexof(my_id, 0, (uptr) haystack, strlen(haystack),
                         strlen(needle), (uptr) ret, (uptr) needle);
  }

  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE char *__dfso_strstr(char *haystack, char *needle,
                                                  dfsan_label haystack_label,
                                                  dfsan_label needle_label,
                                                  dfsan_label *ret_label,
                                                  dfsan_origin haystack_origin,
                                                  dfsan_origin needle_origin,
                                                  dfsan_origin *ret_origin) {
  char *ret =
      __dfsw_strstr(haystack, needle, haystack_label, needle_label, ret_label);
  if (flags().strict_data_dependencies) {
    if (ret)
      *ret_origin = haystack_origin;
  } else {
    size_t needle_len = strlen(needle);
    size_t len = ret ? ret + needle_len - haystack : strlen(haystack) + 1;
    dfsan_origin o = dfsan_read_origin_of_first_taint(haystack, len);
    if (o) {
      *ret_origin = o;
    } else {
      o = dfsan_read_origin_of_first_taint(needle, needle_len + 1);
      *ret_origin = o ? o : (haystack_label ? haystack_origin : needle_origin);
    }
  }

  // Only log if the operation is on tainted data
  if (*ret_label && should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_strindexof(my_id, 0, (uptr) haystack, strlen(haystack),
                         strlen(needle), (uptr) ret, (uptr) needle);
  }

  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE void *__dfsw_memmem(
    const void *haystack, size_t haystacklen,
    const void *needle, size_t needlelen,
    dfsan_label haystack_label, dfsan_label haystacklen_label,
    dfsan_label needle_label, dfsan_label needlelen_label,
    dfsan_label *ret_label) {
  void *ret = memmem(haystack, haystacklen, needle, needlelen);

  if (flags().strict_data_dependencies) {
    *ret_label = ret ? haystack_label : 0;
  } else {
    *ret_label = dfsan_union(dfsan_read_label(haystack, haystacklen),
                             dfsan_union(haystack_label, needle_label));
  }

  if (__dfsan::should_log()) {
    dfsan_label haystack_content_label = dfsan_read_label(haystack, haystacklen);
    if (haystack_content_label) {
      u64 my_id = __dfsan_op_id_tls;
      dfsan_log_memmem(my_id, (uptr)haystack, haystacklen, needlelen,
                       (uptr)ret, (uptr)needle);
    }
  }

  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE void *__dfso_memmem(
    const void *haystack, size_t haystacklen,
    const void *needle, size_t needlelen,
    dfsan_label haystack_label, dfsan_label haystacklen_label,
    dfsan_label needle_label, dfsan_label needlelen_label,
    dfsan_label *ret_label,
    dfsan_origin haystack_origin, dfsan_origin haystacklen_origin,
    dfsan_origin needle_origin, dfsan_origin needlelen_origin,
    dfsan_origin *ret_origin) {
  void *ret = __dfsw_memmem(haystack, haystacklen, needle, needlelen,
                             haystack_label, haystacklen_label,
                             needle_label, needlelen_label, ret_label);
  *ret_origin = ret ? haystack_origin : 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_nanosleep(const struct timespec *req,
                                                   struct timespec *rem,
                                                   dfsan_label req_label,
                                                   dfsan_label rem_label,
                                                   dfsan_label *ret_label) {
  int ret = nanosleep(req, rem);
  *ret_label = 0;
  if (ret == -1) {
    if (rem) {
      // Interrupted by a signal, rem is filled with the remaining time.
      dfsan_set_label(0, rem, sizeof(struct timespec));
    }
  }
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_nanosleep(
    const struct timespec *req, struct timespec *rem, dfsan_label req_label,
    dfsan_label rem_label, dfsan_label *ret_label, dfsan_origin req_origin,
    dfsan_origin rem_origin, dfsan_origin *ret_origin) {
  return __dfsw_nanosleep(req, rem, req_label, rem_label, ret_label);
}

static void clear_msghdr_labels(size_t bytes_written, struct msghdr *msg,
                                int flags) {
  dfsan_set_label(0, msg, sizeof(*msg));
  dfsan_set_label(0, msg->msg_name, msg->msg_namelen);
  dfsan_set_label(0, msg->msg_control, msg->msg_controllen);
  for (size_t i = 0; i < msg->msg_iovlen; ++i) {
    struct iovec *iov = &msg->msg_iov[i];
    size_t iov_written = iov->iov_len;

    // When MSG_TRUNC is not set, we want to avoid setting 0 label on bytes that
    // may not have changed, using bytes_written to bound the 0 label write.
    // When MSG_TRUNC flag is set, bytes_written may be larger than the buffer,
    // and should not be used as a bound.
    if (!(MSG_TRUNC & flags)) {
      if (bytes_written < iov->iov_len) {
        iov_written = bytes_written;
      }
      bytes_written -= iov_written;
    }

    dfsan_set_label(0, iov->iov_base, iov_written);
  }
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_recvmmsg(
    int sockfd, struct mmsghdr *msgvec, unsigned int vlen, int flags,
    struct timespec *timeout, dfsan_label sockfd_label,
    dfsan_label msgvec_label, dfsan_label vlen_label, dfsan_label flags_label,
    dfsan_label timeout_label, dfsan_label *ret_label) {
  int ret = recvmmsg(sockfd, msgvec, vlen, flags, timeout);
  for (int i = 0; i < ret; ++i) {
    dfsan_set_label(0, &msgvec[i].msg_len, sizeof(msgvec[i].msg_len));
    clear_msghdr_labels(msgvec[i].msg_len, &msgvec[i].msg_hdr, flags);
  }
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_recvmmsg(
    int sockfd, struct mmsghdr *msgvec, unsigned int vlen, int flags,
    struct timespec *timeout, dfsan_label sockfd_label,
    dfsan_label msgvec_label, dfsan_label vlen_label, dfsan_label flags_label,
    dfsan_label timeout_label, dfsan_label *ret_label,
    dfsan_origin sockfd_origin, dfsan_origin msgvec_origin,
    dfsan_origin vlen_origin, dfsan_origin flags_origin,
    dfsan_origin timeout_origin, dfsan_origin *ret_origin) {
  return __dfsw_recvmmsg(sockfd, msgvec, vlen, flags, timeout, sockfd_label,
                         msgvec_label, vlen_label, flags_label, timeout_label,
                         ret_label);
}

// If sockfd is tracked (as marked by socket()) this will:
// - Taint the received data
// - Log an 'Input' message.
// - Advance the offset for the socket in the tracked list, unless flags
//   includes MSG_PEEK
//
// XXX: Implement input sinks for recvmsg. With recvmsg's scatter/gather
//      buffers, it's kind of a pain.
SANITIZER_INTERFACE_ATTRIBUTE ssize_t __dfsw_recvmsg(
    int sockfd, struct msghdr *msg, int flags, dfsan_label sockfd_label,
    dfsan_label msg_label, dfsan_label flags_label, dfsan_label *ret_label) {
  ssize_t ret = recvmsg(sockfd, msg, flags);

  // The return value is the length of the message. We don't taint that.
  *ret_label = 0;

  if (!should_introduce_taint("recvmsg")) {
    if (ret >= 0)
      clear_msghdr_labels(ret, msg, flags);
    return ret;
  }

  if (ret <= 0) {
    return ret;
  }

  off64_t offset = dfsan_log_fd_get_offset(sockfd);
  if (offset == -1) {
    // socket not being tracked
    return ret;
  }

  // At this point it should be safe to convert the signed offset to be
  // unsigned so we don't end up mixing signed and unsigned in the
  // computations below.
  uptr curr_offset = (uptr) offset;

  // XXX: This will taint data for each recvmsg call with a different label.
  //      Should we have a per-socket label instead?
  dfsan_label label = socket_label;

  size_t count = 0;
  // At this point it's safe to convert ret to be unsigned. We need this so we
  // can do arithmetic and compare with struct iovec.iov_len which is unsigned.
  size_t total_size = (size_t) ret;

  // Taint the scatter-gather buffers that were read. To figure out how much
  // data to taint we need the max of (returned_value, sum(size of the buffers).
  // According to the man page msg_iovlen and the individual iov_lens are set by
  // the caller not the system call, so we need to iterate over the buffers
  // until we have tainted enough data to match what was read by the system
  // call. However, if MSG_TRUNC was passed in the flags, the returned value
  // will tell you how much data there was to read even if there wasn't enough
  // space to read it in the the passed buffers. #fun
  for (size_t i = 0; i < msg->msg_iovlen; ++i) {
    struct iovec *curr = &msg->msg_iov[i];

    if (count + curr->iov_len > total_size) {
      // partial buffer
      ssize_t delta = total_size - count;
      __dfsan::dfsan_taint_input_range((uptr) curr->iov_base, delta,
                                       curr_offset + count, label);
      count = total_size;
      break;
    }

    __dfsan::dfsan_taint_input_range((uptr) curr->iov_base, curr->iov_len,
                                     curr_offset + count, label);
    count += curr->iov_len;
    if (count == total_size) {
      break;
    }
  }

  // Only advance the offset for the socket if we're not peeking at data: This
  // flag causes the receive operation to return data from the beginning of the
  // receive queue without removing that data from the queue. Thus, a subsequent
  // receive call will return the same data.
  if (!(flags & MSG_PEEK)) {
    dfsan_log_fd_set_offset(sockfd, curr_offset + count);
  }

  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE ssize_t __dfso_recvmsg(
    int sockfd, struct msghdr *msg, int flags, dfsan_label sockfd_label,
    dfsan_label msg_label, dfsan_label flags_label, dfsan_label *ret_label,
    dfsan_origin sockfd_origin, dfsan_origin msg_origin,
    dfsan_origin flags_origin, dfsan_origin *ret_origin) {
  ssize_t ret = recvmsg(sockfd, msg, flags);
  if (ret >= 0)
    clear_msghdr_labels(ret, msg, flags);
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int
__dfsw_socketpair(int domain, int type, int protocol, int sv[2],
                  dfsan_label domain_label, dfsan_label type_label,
                  dfsan_label protocol_label, dfsan_label sv_label,
                  dfsan_label *ret_label) {
  int ret = socketpair(domain, type, protocol, sv);
  *ret_label = 0;
  if (ret == 0) {
    dfsan_set_label(0, sv, sizeof(*sv) * 2);
  }
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_socketpair(
    int domain, int type, int protocol, int sv[2], dfsan_label domain_label,
    dfsan_label type_label, dfsan_label protocol_label, dfsan_label sv_label,
    dfsan_label *ret_label, dfsan_origin domain_origin,
    dfsan_origin type_origin, dfsan_origin protocol_origin,
    dfsan_origin sv_origin, dfsan_origin *ret_origin) {
  return __dfsw_socketpair(domain, type, protocol, sv, domain_label, type_label,
                           protocol_label, sv_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_getsockopt(
    int sockfd, int level, int optname, void *optval, socklen_t *optlen,
    dfsan_label sockfd_label, dfsan_label level_label,
    dfsan_label optname_label, dfsan_label optval_label,
    dfsan_label optlen_label, dfsan_label *ret_label) {
  int ret = getsockopt(sockfd, level, optname, optval, optlen);
  if (ret != -1 && optval && optlen) {
    dfsan_set_label(0, optlen, sizeof(*optlen));
    dfsan_set_label(0, optval, *optlen);
  }
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_getsockopt(
    int sockfd, int level, int optname, void *optval, socklen_t *optlen,
    dfsan_label sockfd_label, dfsan_label level_label,
    dfsan_label optname_label, dfsan_label optval_label,
    dfsan_label optlen_label, dfsan_label *ret_label,
    dfsan_origin sockfd_origin, dfsan_origin level_origin,
    dfsan_origin optname_origin, dfsan_origin optval_origin,
    dfsan_origin optlen_origin, dfsan_origin *ret_origin) {
  return __dfsw_getsockopt(sockfd, level, optname, optval, optlen, sockfd_label,
                           level_label, optname_label, optval_label,
                           optlen_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_getsockname(
    int sockfd, struct sockaddr *addr, socklen_t *addrlen,
    dfsan_label sockfd_label, dfsan_label addr_label, dfsan_label addrlen_label,
    dfsan_label *ret_label) {
  socklen_t origlen = addrlen ? *addrlen : 0;
  int ret = getsockname(sockfd, addr, addrlen);
  if (ret != -1 && addr && addrlen) {
    socklen_t written_bytes = origlen < *addrlen ? origlen : *addrlen;
    dfsan_set_label(0, addrlen, sizeof(*addrlen));
    dfsan_set_label(0, addr, written_bytes);
  }
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_getsockname(
    int sockfd, struct sockaddr *addr, socklen_t *addrlen,
    dfsan_label sockfd_label, dfsan_label addr_label, dfsan_label addrlen_label,
    dfsan_label *ret_label, dfsan_origin sockfd_origin,
    dfsan_origin addr_origin, dfsan_origin addrlen_origin,
    dfsan_origin *ret_origin) {
  return __dfsw_getsockname(sockfd, addr, addrlen, sockfd_label, addr_label,
                            addrlen_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_getpeername(
    int sockfd, struct sockaddr *addr, socklen_t *addrlen,
    dfsan_label sockfd_label, dfsan_label addr_label, dfsan_label addrlen_label,
    dfsan_label *ret_label) {
  socklen_t origlen = addrlen ? *addrlen : 0;
  int ret = getpeername(sockfd, addr, addrlen);
  if (ret != -1 && addr && addrlen) {
    socklen_t written_bytes = origlen < *addrlen ? origlen : *addrlen;
    dfsan_set_label(0, addrlen, sizeof(*addrlen));
    dfsan_set_label(0, addr, written_bytes);
  }
  *ret_label = 0;
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_getpeername(
    int sockfd, struct sockaddr *addr, socklen_t *addrlen,
    dfsan_label sockfd_label, dfsan_label addr_label, dfsan_label addrlen_label,
    dfsan_label *ret_label, dfsan_origin sockfd_origin,
    dfsan_origin addr_origin, dfsan_origin addrlen_origin,
    dfsan_origin *ret_origin) {
  return __dfsw_getpeername(sockfd, addr, addrlen, sockfd_label, addr_label,
                            addrlen_label, ret_label);
}

// Type of the function passed to dfsan_set_write_callback.
typedef void (*write_dfsan_callback_t)(int fd, const void *buf, ssize_t count);

// Calls to dfsan_set_write_callback() set the values in this struct.
// Calls to the custom version of write() read (and invoke) them.
static struct {
  write_dfsan_callback_t write_callback = nullptr;
} write_callback_info;

SANITIZER_INTERFACE_ATTRIBUTE void __dfsw_dfsan_set_write_callback(
    write_dfsan_callback_t write_callback, dfsan_label write_callback_label,
    dfsan_label *ret_label) {
  write_callback_info.write_callback = write_callback;
}

SANITIZER_INTERFACE_ATTRIBUTE void __dfso_dfsan_set_write_callback(
    write_dfsan_callback_t write_callback, dfsan_label write_callback_label,
    dfsan_label *ret_label, dfsan_origin write_callback_origin,
    dfsan_origin *ret_origin) {
  write_callback_info.write_callback = write_callback;
}

static inline void setup_tls_args_for_write_callback(
    dfsan_label fd_label, dfsan_label buf_label, dfsan_label count_label,
    bool origins, dfsan_origin fd_origin, dfsan_origin buf_origin,
    dfsan_origin count_origin) {
  // The callback code will expect argument shadow labels in the args TLS,
  // and origin labels in the origin args TLS.
  // Previously this was done by a trampoline, but we want to remove this:
  // https://github.com/llvm/llvm-project/issues/54172
  //
  // Instead, this code is manually setting up the args TLS data.
  //
  // The offsets used need to correspond with the instrumentation code,
  // see llvm/lib/Transforms/Instrumentation/DataFlowSanitizer.cpp
  // DFSanFunction::getShadowForTLSArgument.
  // https://github.com/llvm/llvm-project/blob/0acc9e4b5edd8b39ff3d4c6d0e17f02007671c4e/llvm/lib/Transforms/Instrumentation/DataFlowSanitizer.cpp#L1684
  // https://github.com/llvm/llvm-project/blob/0acc9e4b5edd8b39ff3d4c6d0e17f02007671c4e/llvm/lib/Transforms/Instrumentation/DataFlowSanitizer.cpp#L125
  //
  // Here the arguments are all primitives, but it can be more complex
  // to compute offsets for array/aggregate type arguments.
  //
  // TODO(browneee): Consider a builtin to improve maintainabliity.
  // With a builtin, we would provide the argument labels via builtin,
  // and the builtin would reuse parts of the instrumentation code to ensure
  // that this code and the instrumentation can never be out of sync.
  // Note: Currently DFSan instrumentation does not run on this code, so
  // the builtin may need to be handled outside DFSan instrumentation.
  dfsan_set_arg_tls(0, fd_label);
  dfsan_set_arg_tls(1, buf_label);
  dfsan_set_arg_tls(2, count_label);
  if (origins) {
    dfsan_set_arg_origin_tls(0, fd_origin);
    dfsan_set_arg_origin_tls(1, buf_origin);
    dfsan_set_arg_origin_tls(2, count_origin);
  }
}

int dfsan_write(int fd, const void *buf, size_t count) {
   ssize_t ret = write(fd, buf, count);

  if (ret < 0 || !__dfsan::should_log()) {
    return ret;
  }

  // With output_fd set, that fd is logged even when untainted so output
  // offsets stay aligned and every other fd is ignored.
  if (flags().output_fd >= 0) {
    if (fd != flags().output_fd)
      return ret;
  } else if (!dfsan_is_labeled(buf, count)) {
    return ret;
  }

  if ((ssize_t) count != ret) {
    Report("WARNING: Didn't send all requested data %llu vs %llu. "
           "Logged output information may not match what happened at run "
           "time\n.", count, ret);
  }

  u64 instr_id = __dfsan_op_id_tls;
  dfsan_log_output(instr_id, (uptr) buf, count);

  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int
__dfsw_write(int fd, const void *buf, size_t count,
             dfsan_label fd_label, dfsan_label buf_label,
             dfsan_label count_label, dfsan_label *ret_label) {
  if (write_callback_info.write_callback) {
    setup_tls_args_for_write_callback(fd_label, buf_label, count_label, false,
                                      0, 0, 0);
    write_callback_info.write_callback(fd, buf, count);
  }

  *ret_label = 0;
  __dfsan::WriteCtx ctx;
  __dfsan::pre_write(fd, &ctx);
  int ret = dfsan_write(fd, buf, count);
  if (ret > 0)
    __dfsan::post_write(fd, &ctx, ctx.pos, buf, (size_t)ret, count_label);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_write(
    int fd, const void *buf, size_t count, dfsan_label fd_label,
    dfsan_label buf_label, dfsan_label count_label, dfsan_label *ret_label,
    dfsan_origin fd_origin, dfsan_origin buf_origin, dfsan_origin count_origin,
    dfsan_origin *ret_origin) {
  if (write_callback_info.write_callback) {
    setup_tls_args_for_write_callback(fd_label, buf_label, count_label, true,
                                      fd_origin, buf_origin, count_origin);
    write_callback_info.write_callback(fd, buf, count);
  }

  *ret_label = 0;
  __dfsan::WriteCtx ctx;
  __dfsan::pre_write(fd, &ctx);
  int ret = dfsan_write(fd, buf, count);
  if (ret > 0)
    __dfsan::post_write(fd, &ctx, ctx.pos, buf, (size_t)ret, count_label);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE ssize_t
__dfsw_pwrite(int fd, const void *buf, size_t count, off_t offset,
              dfsan_label fd_label, dfsan_label buf_label,
              dfsan_label count_label, dfsan_label offset_label,
              dfsan_label *ret_label) {
  __dfsan::WriteCtx ctx;
  __dfsan::pre_write(fd, &ctx);
  ssize_t ret = pwrite(fd, buf, count, offset);
  *ret_label = 0;
  if (ret > 0)
    __dfsan::post_write(fd, &ctx, (s64)offset, buf, (size_t)ret, count_label);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE ssize_t __dfso_pwrite(
    int fd, const void *buf, size_t count, off_t offset, dfsan_label fd_label,
    dfsan_label buf_label, dfsan_label count_label, dfsan_label offset_label,
    dfsan_label *ret_label, dfsan_origin fd_origin, dfsan_origin buf_origin,
    dfsan_origin count_origin, dfsan_origin offset_origin,
    dfsan_origin *ret_origin) {
  return __dfsw_pwrite(fd, buf, count, offset, fd_label, buf_label,
                       count_label, offset_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE ssize_t
__dfsw_pwrite64(int fd, const void *buf, size_t count, off64_t offset,
                dfsan_label fd_label, dfsan_label buf_label,
                dfsan_label count_label, dfsan_label offset_label,
                dfsan_label *ret_label) {
  __dfsan::WriteCtx ctx;
  __dfsan::pre_write(fd, &ctx);
  ssize_t ret = pwrite64(fd, buf, count, offset);
  *ret_label = 0;
  if (ret > 0)
    __dfsan::post_write(fd, &ctx, (s64)offset, buf, (size_t)ret, count_label);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE ssize_t __dfso_pwrite64(
    int fd, const void *buf, size_t count, off64_t offset,
    dfsan_label fd_label, dfsan_label buf_label, dfsan_label count_label,
    dfsan_label offset_label, dfsan_label *ret_label, dfsan_origin fd_origin,
    dfsan_origin buf_origin, dfsan_origin count_origin,
    dfsan_origin offset_origin, dfsan_origin *ret_origin) {
  return __dfsw_pwrite64(fd, buf, count, offset, fd_label, buf_label,
                         count_label, offset_label, ret_label);
}

static size_t do_fread(bool unlocked, void *ptr, size_t size,
                       size_t nmemb, FILE *stream,
                       dfsan_label ptr_label, dfsan_label size_label,
                       dfsan_label nmemb_label,
                       dfsan_label stream_label,
                       dfsan_label *ret_label) {
  off64_t offset = 0;
  bool introduce_taint = __dfsan::should_introduce_taint("fread");

  if (introduce_taint) {
    /* Get the file's offset before we do the read */
    /* XXX: If the stream has been closed this will segfault. One way to get
     * around this would be to have our own table for the offset for FILE
     * objects like we do for sockets. Another would be to get the offset
     * *after* the fread and substract how much was read from it. */
    offset = ftello(stream);
    if (offset == -1) {
      introduce_taint= true;
    }
  }

  size_t ret;
  if (unlocked) {
    ret = fread_unlocked(ptr, size, nmemb, stream);
  } else {
    ret = fread(ptr, size, nmemb, stream);
  }

  size_t total = size * ret;

  // At this point it should be safe to convert the signed offset to be unsigned
  // so we don't end up mixing signed and unsigned in the computations below.
  uptr curr_offset = (uptr) offset;

  if (introduce_taint) {
    u64 my_id = __dfsan_op_id_tls;
    __dfsan::dfsan_log_fread(my_id, (u64)stream, (u64)curr_offset, (u64)size,
                             (u64)nmemb, nmemb_label);
    *ret_label = fread_label;
    // A later stat of this file reports its size as the stream's file_size.
    struct stat st;
    if (fstat(fileno(stream), &st) == 0)
      __dfsan::note_sized_file((u64)st.st_dev, (u64)st.st_ino, (u64)stream);
  } else {
    *ret_label = 0;
  }

  if (!introduce_taint || !ret) {
    dfsan_set_label(0, ptr, total);
    return ret;
  }

  dfsan_label label = fread_label;

  // XXX: We don't log an input op because the length of an fread is
  // size * nmemb, and we don't have a notion of a union for ids. What to do?
  __dfsan::dfsan_taint_input_range((uptr) ptr, total, curr_offset, label);

  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE size_t
__dfsw_fread(void *ptr, size_t size, size_t nmemb, FILE *stream,
             dfsan_label ptr_label, dfsan_label size_label,
             dfsan_label nmemb_label, dfsan_label stream_label,
             dfsan_label *ret_label) {
  return do_fread(/*unlocked = */ false, ptr, size, nmemb, stream, ptr_label,
                  size_label, nmemb_label, stream_label,
                  ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE size_t
__dfsw_fread_unlocked(void *ptr, size_t size, size_t nmemb, FILE *stream,
                      dfsan_label ptr_label, dfsan_label size_label,
                      dfsan_label nmemb_label, dfsan_label stream_label,
                      dfsan_label *ret_label) {
  return do_fread(/*unlocked = */ true, ptr, size, nmemb, stream, ptr_label,
                  size_label, nmemb_label, stream_label,
                  ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE int
__dfsw_fseek(FILE *stream, long offset, int whence,
             dfsan_label stream_label, dfsan_label offset_label,
             dfsan_label whence_label, dfsan_label *ret_label) {
  int ret = fseek(stream, offset, whence);
  *ret_label = 0;
  if (ret == 0 && should_log())
    __dfsan::dfsan_log_file_set_at_end(stream,
                                       whence == SEEK_END && offset == 0);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE long
__dfsw_ftell(FILE *stream, dfsan_label stream_label, dfsan_label *ret_label) {
  long ret = ftell(stream);
  *ret_label = 0;
  if (ret != -1 && should_log() && dfsan_log_file_is_at_end(stream)) {
    u64 my_id = __dfsan_op_id_tls;
    *ret_label = fread_label;
    dfsan_log_ftell(my_id, (u64) stream);
  }
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE off_t
__dfsw_ftello(FILE *stream, dfsan_label stream_label, dfsan_label *ret_label) {
  off_t ret = ftello(stream);
  *ret_label = 0;
  if (ret != (off_t)-1 && should_log() &&
      __dfsan::dfsan_log_file_is_at_end(stream)) {
    u64 my_id = __dfsan_op_id_tls;
    *ret_label = fread_label;
    __dfsan::dfsan_log_ftell(my_id, (u64) stream);
  }
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int
__dfsw_fgetc(FILE *stream, dfsan_label stream_label, dfsan_label *ret_label) {
  off64_t offset = ftello(stream);
  int ret = fgetc(stream);
  *ret_label = 0;
  if (ret == EOF || !should_log() || offset == -1)
    return ret;
  u64 my_id = __dfsan_op_id_tls;
  *ret_label = fread_label;
  __dfsan::dfsan_log_fgetc(my_id, (u64) stream, (u64) offset);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int
__dfsw_feof(FILE *stream, dfsan_label stream_label, dfsan_label *ret_label) {
  int ret = feof(stream);
  *ret_label = 0;
  if (!should_log())
    return ret;
  off64_t offset = ftello(stream);
  if (offset == -1)
    return ret;
  u64 my_id = __dfsan_op_id_tls;
  *ret_label = fread_label;
  __dfsan::dfsan_log_feof(my_id, (u64) stream, (u64) offset);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE int
__dfso_feof(FILE *stream, dfsan_label stream_label, dfsan_label *ret_label,
            dfsan_origin stream_origin, dfsan_origin *ret_origin) {
  int ret = __dfsw_feof(stream, stream_label, ret_label);
  *ret_origin = 0;
  return ret;
}

inline void *do_malloc(size_t size,
                       int size_arg,
                       dfsan_label size_label,
                       dfsan_label *ret_label) {
  void *ret = malloc(size);
  if (!ret) {
    // A failed allocation (allocator_may_return_null=1): there is no block to
    // label or to log.  Labelling [0, size) crashed the process, and a logged
    // buffer at address 0 would cover every later address in the parser.
    *ret_label = 0;
    return ret;
  }
  if (__dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_malloc(my_id, size_arg, size, (u64)ret, size_label);
  }
  // Don't taint the newly allocated data, nor the returned pointer
  dfsan_set_label(0, ret, size);
  *ret_label = 0;

  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE void* __dfsw_realloc(
    void *ptr, size_t size, dfsan_label ptr_label,
    dfsan_label size_label, dfsan_label *ret_label) {
  // The man page states that the realloc of a nullptr is
  // just a malloc, so we take that literally and just substitute a
  // malloc here, complete with logging
  if (ptr == nullptr) {
    return do_malloc(size, 1, size_label, ret_label);
  }

  void *ret = realloc(ptr, size);

  if (!ret && size) {
    // A failed reallocation: the old block is untouched, nothing moved.
    *ret_label = 0;
    return ret;
  }

  if (__dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    // XXX: At some point, we should log the information necessary to
    // make this a sink
    dfsan_log_realloc(my_id, size, (u64)ret, (u64)ptr);
  }

  *ret_label = 0;

  // The allocator's realloc moved the labels; the old shadow is cleared by now.
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE void* __dfso_realloc(
    void *ptr, size_t size, dfsan_label ptr_label, dfsan_label size_label,
    dfsan_label *ret_label, dfsan_origin ptr_origin, dfsan_origin size_origin,
    dfsan_origin ret_origin) {
  void *ret = realloc(ptr, size);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE void* __dfsw_malloc(
    size_t size, dfsan_label size_label, dfsan_label *ret_label) {
  return do_malloc(size, 0, size_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE void* __dfso_malloc(
    size_t size, dfsan_label size_label, dfsan_label *ret_label,
    dfsan_origin size_origin, dfsan_origin ret_origin) {
  void *ret = malloc(size);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE void __dfsw_free(
    void *ptr, dfsan_label ptr_label) {
  if (__dfsan::should_log()) {
    dfsan_log_free((u64) ptr);
  }
  free(ptr);
}

SANITIZER_INTERFACE_ATTRIBUTE void __dfso_free(
    void *ptr, dfsan_label ptr_label, dfsan_origin ptr_origin) {
  free(ptr);
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_socket(
    int domain, int type, int protocol, dfsan_label domain_label,
    dfsan_label type_label, dfsan_label protocol_label,
    dfsan_label *ret_label) {
  int sockfd = socket(domain, type, protocol);

  *ret_label = 0;

  if (sockfd == -1 || !__dfsan::should_log()) {
    return sockfd;
  }

  // Some sockets we're not interested in:
  // - AF_NETLINK is for communication with the kernel
  // - AF_ALG is an interface to kernel crypto API
  if (domain == AF_NETLINK || domain == AF_ALG) {
    return sockfd;
  }

  dfsan_log_fd_add(sockfd);

  return sockfd;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_socket(
    int domain, int type, int protocol, dfsan_label domain_label,
    dfsan_label type_label, dfsan_label protocol_label,
    dfsan_label *ret_label, dfsan_origin domain_origin,
    dfsan_origin type_origin, dfsan_origin protocol_origin,
    dfsan_origin ret_origin) {
  return socket(domain, type, protocol);
}

// An util function to do some extra processing once accept has been called.
// Used by both accept and accept4. It will add the accepted socket to our
// file descriptor tracking list if necessary.
static void dfsan_process_accept(int sockfd, int clientfd) {
  if (clientfd == -1 || !__dfsan::should_log()) {
    return;
  }

  // Check if the listening socket is being tracked and if so
  // add the client socket to the tracked list too.
  if (dfsan_log_fd_get_offset(sockfd) != -1) {
    dfsan_log_fd_add(clientfd);
  }
}

SANITIZER_INTERFACE_ATTRIBUTE int
__dfsw_accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen,
              dfsan_label sockfd_label, dfsan_label addr_label,
              dfsan_label addrlen_label,
              dfsan_label *ret_label) {
  int clientfd = accept(sockfd, addr, addrlen);

  dfsan_process_accept(sockfd, clientfd);

  *ret_label = 0;

  return clientfd;
}

SANITIZER_INTERFACE_ATTRIBUTE int
__dfsw_accept4(int sockfd, struct sockaddr *addr, socklen_t *addrlen,
               int accept_flags,
               dfsan_label sockfd_label, dfsan_label addr_label,
               dfsan_label addrlen_label, dfsan_label flags_label,
               dfsan_label *ret_label) {
  int clientfd = accept4(sockfd, addr, addrlen, accept_flags);

  dfsan_process_accept(sockfd, clientfd);

  *ret_label = 0;

  return clientfd;
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfsw_close(
    int fd, dfsan_label fd_label, dfsan_label *ret_label) {
  if (__dfsan::should_log()) {
    dfsan_log_fd_remove(fd);
  }

  *ret_label = 0;

  return close(fd);
}

SANITIZER_INTERFACE_ATTRIBUTE int __dfso_close(
    int fd, dfsan_label fd_label, dfsan_label *ret_label,
    dfsan_origin fd_origin, dfsan_origin ret_origin) {
  return close(fd);
}

#define recvfrom_done(safe_buffer, orig_buffer, len) do {                      \
  memcpy(orig_buffer, safe_buffer, len);                                       \
  free(safe_buffer);                                                           \
} while (0)

// Util function for recv and recvfrom. recv is recvfrom with
// src_addr and addrlen set to NULL.
// If do_recv is true, then you want us to call recv, otherwise recvfrom
// will be called. This mostly matters for the runtime flag that determines
// which function can introduce taint (see should_introduce_taint)
//
// If sockfd is tracked (as marked by socket()) this will:
// - Taint the received data
// - Log an 'Input' message.
// - Advance the offset for the socket in the tracked list, unless
//   recv_flags includes MSG_PEEK
// - We ignore src_addr and addrlen completely.
static ssize_t
do_recvfrom(int sockfd, void *buf, size_t len, int recv_flags,
            struct sockaddr *src_addr, socklen_t *addrlen,
            bool do_recv, dfsan_label buf_label, dfsan_label len_label,
            dfsan_label *ret_label) {
  // The return value is the length of the data received. We don't taint that.
  *ret_label = 0;

  bool introduce_taint;
  if (do_recv) {
    introduce_taint = __dfsan::should_introduce_taint("recv");
  } else {
    introduce_taint = __dfsan::should_introduce_taint("recvfrom");
  }

  void *safe_buffer = dfsan_get_safe_input_buffer(len);
  if (!safe_buffer) {
    Die();
  }

  ssize_t ret;
  if (do_recv) {
    ret = recv(sockfd, safe_buffer, len, recv_flags);
  } else {
    ret = recvfrom(sockfd, safe_buffer, len, recv_flags,
                   src_addr, addrlen);
  }
  if (ret <= 0) {
    free(safe_buffer);
    return ret;
  }

  // Clear the taint for both src_addr and addrlen since they get
  // filled in by recvfrom.
  //
  // Note that this is not 100% correct:
  // if the underlying protocol doesn't provide the source address
  // of the message then scr_addr won't get filled in by recvfrom
  // and we shouldn't be clearing the taint.
  if (src_addr) {
    dfsan_set_label(0, src_addr, *addrlen);
    dfsan_set_label(0, addrlen, sizeof(*addrlen));
  }

  if (!introduce_taint) {
    recvfrom_done(safe_buffer, buf, ret);
    return ret;
  }

  off64_t offset = dfsan_log_fd_get_offset(sockfd);
  if (offset == -1) {
    // socket not being tracked
    recvfrom_done(safe_buffer, buf, ret);
    return ret;
  }

  // At this point it should be safe to convert the signed offset to be
  // unsigned so we don't end up mixing signed and unsigned in the
  // computations below.
  uptr curr_offset = (uptr) offset;

  // We need ret to be unsigned so we can do arithmetic safely. We can safely
  // do this now because we know (from the check after the real recv call)
  // that it's positive.
  size_t total_size = (size_t) ret;

  // XXX: This will taint data for each call with a different
  // label. Should we have a per-socket label instead?
  dfsan_label label = socket_label;

  __dfsan::dfsan_taint_input_range((uptr) buf, total_size, curr_offset, label);

  // Only advance the offset for the socket if we're not peeking at data: This
  // flag causes the receive operation to return data from the beginning of
  // the receive queue without removing that data from the queue.  Thus, a
  // subsequent receive call will return the same data.
  if (!(recv_flags & MSG_PEEK)) {
    dfsan_log_fd_set_offset(sockfd, curr_offset + total_size);
  }

  if (len_label || buf_label) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_input_fn(my_id, 2, total_size, 1, (uptr) buf,
                       len_label, buf_label);
  }

  recvfrom_done(safe_buffer, buf, ret);
  return ret;
}

#undef recvfrom_done

SANITIZER_INTERFACE_ATTRIBUTE ssize_t
__dfsw_recvfrom(int sockfd, void *buf, size_t len, int recv_flags,
                struct sockaddr *src_addr, socklen_t *addrlen,
                dfsan_label sockfd_label, dfsan_label buf_label,
                dfsan_label len_label, dfsan_label flags_label,
                dfsan_label src_addr_label, dfsan_label addrlen_label,
                dfsan_label *ret_label) {
  return do_recvfrom(sockfd, buf, len, recv_flags, src_addr, addrlen,
                     false, buf_label, len_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE ssize_t
__dfsw_recv(int sockfd, void *buf, size_t len, int recv_flags,
            dfsan_label sockfd_label, dfsan_label buf_label,
            dfsan_label len_label, dfsan_label flags_label,
            dfsan_label *ret_label) {
  return do_recvfrom(sockfd, buf, len, recv_flags, nullptr, nullptr,
                     true, buf_label, len_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE ssize_t
__dfsw_sendto(int sockfd, const void *buf, size_t len, int flags,
              const struct sockaddr *dest_addr, socklen_t addrlen,
              dfsan_label sockfd_label, dfsan_label buf_label,
              dfsan_label len_label, dfsan_label flags_label,
              dfsan_label dest_addr_label, dfsan_label addrlen_label,
              dfsan_label *ret_label) {
  // Don't care about ret label
  *ret_label = 0;
  ssize_t ret = sendto(sockfd, buf, len, flags, dest_addr, addrlen);

  if (len != (size_t) ret) {
    Report("WARNING: Didn't send all requested data %llu vs %llu. "
           "It is possible the program handles this itself.\n", len, ret);
  }

  if (ret < 0) {
    return ret;
  }

  if (!__dfsan::should_log()) {
    return ret;
  }

  if (!dfsan_is_labeled(buf, len)) {
    return ret;
  }

  u64 instr_id = __dfsan_op_id_tls;
  dfsan_log_output(instr_id, (uptr) buf, len);

  return ret;
}


// ioctl wrapper. This is a giant hack with a long sad story.
//
// ioctls can have out parameters. if the memory used by those
// out parameters happens to be tainted before the ioctl call
// (due e.g. to stack memory reuse) then we need to make sure
// that taint is cleared after the ioctl has returned.
//
// An explicit example may make this easier to understand.
// void foo() {
//   char tainted_stack_buf[100];
//   ...
//   dfsan_set_label(a_label, tainted_stack_buf, 100);
// }
//
// void bar() {
//    char untainted_stack_buf[100];
//    ...
//    ioctl(fd, request, untainted_stack_buf);
// }
//
// void main() {
//   foo();
//   bar():
// }
//
// In this scenario, there's a good chance that tainted_stack_buf
// and untainted_stack_buf will have the same address. If foo()
// doesn't clear that taint before it returns, then at the
// beginning of bar() you could check and see that untainted_stack_buf
// shows up as untainted. This is okay because at this point that
// memory is uninitialized so anything goes.
//
// However, once the ioctl returns, that memory is no longer considered
// uninitialized. But since ioctl is completely opaque to us, the
// initialization didn't propagate to the shadow memory and
// untainted_stack_buf will still show up as being tainted. Bad news.
//
// Since ioctl is itself a giant hack i mean a swiss army knife that
// can do anything you want it to do, there's no way to blindly
// know a) whether there's an out parameter b) the size of that
// out parameter.
//
// Thus we have this hack. We will slowly add requests to handle as
// we find them in the wild causing trouble. Please make sure the test
// for ioctl keeps up with those changes.
SANITIZER_INTERFACE_ATTRIBUTE int
__dfsw_ioctl(int fd, unsigned long request, dfsan_label fd_label,
             dfsan_label request_label, dfsan_label *va_labels,
             dfsan_label *ret_label, ...) {
  va_list ap;
  va_start(ap, ret_label);

  char *argp = va_arg(ap, char *);

  if (request == SIOCGIFNAME) {
    dfsan_set_label(0, argp, sizeof(struct ifreq));
  } else if (request == TIOCGWINSZ) {
    dfsan_set_label(0, argp, sizeof(struct winsize));
  } else if (request == TCGETS) {
    // isatty()
    dfsan_set_label(0, argp, sizeof(struct termios));
  } else {
    // See ioctl_list(2) for translation between the
    // request number and the human name and from there
    // decide if we should handle it.
    Report("WARNING: Unhandled ioctl. Request 0x%x. See ioctl_list(2)\n",
           request);
  }

  int ret = ioctl(fd, request, argp);

  va_end(ap);

  *ret_label = 0;
  return ret;
}


struct strtok_r_saveptr {
  char *saveptr;
  char *str;
  size_t str_len;
  const char *delim;
  size_t delim_len;
  dfsan_label str_label;
  dfsan_label delim_label;
  dfsan_label data_label;
};

static char * do_strtok_r(char *str, const char *delim, char **saveptr,
                          dfsan_label str_label, dfsan_label delim_label,
                          dfsan_label saveptr_label,
                          dfsan_label *ret_label) {
  char *ret;
  strtok_r_saveptr *our_saveptr;
  if (str) {
    // strtok will add null bytes in place so we need to save the original
    // length of the string before calling it.
    size_t orig_strlen = strlen(str);
    ret = strtok_r(str, delim, saveptr);
    if (!ret) {
      // Failed on first try, nothing to do, I think?
      *ret_label = 0;
      return ret;
    }
    // First call, allocate a new "saveptr" structure with all the info
    // we'll need for subsequent calls
    our_saveptr = (strtok_r_saveptr *)malloc(sizeof(strtok_r_saveptr));
    our_saveptr->saveptr = *saveptr;
    our_saveptr->str = str;
    our_saveptr->str_len = orig_strlen;
    our_saveptr->delim = delim;
    our_saveptr->delim_len = strlen(delim);
    our_saveptr->delim_label = delim_label;
    our_saveptr->data_label = dfsan_read_label(str, strlen(str));
    *saveptr = (char *)our_saveptr;
  } else {
    // Subsequent call, retrieve our saveptr
    our_saveptr = (strtok_r_saveptr *)(*saveptr);
    ret = strtok_r(str, delim, &our_saveptr->saveptr);
    if (!ret) {
      // We're done
      free(our_saveptr);
      *ret_label = 0;
      return ret;
    }
    // This is kind of a horrible hack but I don't know another
    // way to know where the indexof operation started from.
    our_saveptr->str = our_saveptr->saveptr;
  }

  // If we get here strtok returned non-null.
  if (flags().strict_data_dependencies) {
    // For strict data dependencies it means that the taint for the returned
    // pointer is the same as the one for the input string.
    *ret_label = ret ? our_saveptr->str_label : 0;
  } else {
    *ret_label = dfsan_union(our_saveptr->str_label,
                             dfsan_union(our_saveptr->delim_label,
                                         our_saveptr->data_label));
  }

  // Only log if the operation is on tainted data
  if (*ret_label && should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_strindexof(my_id, 0,
                         (uptr) our_saveptr->str, our_saveptr->str_len,
                         our_saveptr->delim_len, (uptr) ret,
                         (uptr) our_saveptr->delim);
  }

  // All done
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE char *
__dfsw_strtok_r(char *str, const char *delim, char **saveptr,
                dfsan_label str_label, dfsan_label delim_label,
                dfsan_label saveptr_label,
                dfsan_label *ret_label) {
  return do_strtok_r(str, delim, saveptr, str_label, delim_label,
                     saveptr_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE char *
__dfsw___strtok_r(char *str, const char *delim, char **saveptr,
                  dfsan_label str_label, dfsan_label delim_label,
                  dfsan_label saveptr_label,
                  dfsan_label *ret_label) {
  return do_strtok_r(str, delim, saveptr, str_label, delim_label,
                     saveptr_label, ret_label);
}

}  // namespace __dfsan

// Type used to extract a dfsan_label with va_arg()
typedef int dfsan_label_va;

// Formats a chunk either a constant string or a single format directive (e.g.,
// '%.3f').
struct Formatter {
  Formatter(char *str_, const char *fmt_, size_t size_)
      : str(str_),
        str_off(0),
        size(size_),
        fmt_start(fmt_),
        fmt_cur(fmt_),
        width(-1),
        num_scanned(-1),
        skip(false) {}

  int format() {
    char *tmp_fmt = build_format_string();
    int retval =
        snprintf(str + str_off, str_off < size ? size - str_off : 0, tmp_fmt,
                 0 /* used only to avoid warnings */);
    free(tmp_fmt);
    return retval;
  }

  template <typename T> int format(T arg) {
    char *tmp_fmt = build_format_string();
    int retval;
    if (width >= 0) {
      retval = snprintf(str + str_off, str_off < size ? size - str_off : 0,
                        tmp_fmt, width, arg);
    } else {
      retval = snprintf(str + str_off, str_off < size ? size - str_off : 0,
                        tmp_fmt, arg);
    }
    free(tmp_fmt);
    return retval;
  }

  char *build_format_string() {
    size_t fmt_size = fmt_cur - fmt_start + 1;
    char *new_fmt = (char *)malloc(fmt_size + 1);
    assert(new_fmt);
    internal_memcpy(new_fmt, fmt_start, fmt_size);
    new_fmt[fmt_size] = '\0';
    return new_fmt;
  }

  char *str_cur() { return str + str_off; }

  size_t num_written_bytes(int retval) {
    if (retval < 0) {
      return 0;
    }

    size_t num_avail = str_off < size ? size - str_off : 0;
    if (num_avail == 0) {
      return 0;
    }

    size_t num_written = retval;
    // A return value of {v,}snprintf of size or more means that the output was
    // truncated.
    if (num_written >= num_avail) {
      num_written -= num_avail;
    }

    return num_written;
  }

  char *str;
  size_t str_off;
  size_t size;
  const char *fmt_start;
  const char *fmt_cur;
  int width;
  int num_scanned;
  bool skip;
};

// Context for collecting per-argument segment info from format_buffer, used
// for logging.  Only populated when should_log() is true.
struct SprintfLogCtx {
  static const u32 kMaxSegs = 32;
  SprintfStrSeg str_segs[kMaxSegs];
  u32 n_str_segs = 0;
  SprintfIntSeg int_segs[kMaxSegs];
  u32 n_int_segs = 0;
  // Operand index in the *instrumented* call instruction of the first variadic
  // argument.  DFSan rewrites variadic calls as:
  //   __dfsw_sprintf(str, fmt, str_label, fmt_label, va_labels*, ret_label*, val...)
  // 2 fixed args + 2 labels + 2 pointers = first variadic at index 6.
  // snprintf has 3 fixed args (str, n, fmt) + 3 labels + 2 pointers = index 8.
  u32 first_va_arg_num = 6;
};

// Context for collecting per-argument segment info from scan_buffer, used
// for logging.  Only populated when should_log() is true.
struct SscanfLogCtx {
  static const u32 kMaxSegs = 32;
  ScanfStrSeg str_segs[kMaxSegs];
  u32 n_str_segs = 0;
  ScanfIntSeg int_segs[kMaxSegs];
  u32 n_int_segs = 0;
};

// Formats the input and propagates the input labels to the output. The output
// is stored in 'str'. 'size' bounds the number of output bytes. 'format' and
// 'ap' are the format string and the list of arguments for formatting. Returns
// the return value vsnprintf would return.
//
// The function tokenizes the format string in chunks representing either a
// constant string or a single format directive (e.g., '%.3f') and formats each
// chunk independently into the output string. This approach allows to figure
// out which bytes of the output string depends on which argument and thus to
// propagate labels more precisely.
//
// WARNING: This implementation does not support conversion specifiers with
// positional arguments.
static int format_buffer(char *str, size_t size, const char *fmt,
                         dfsan_label *va_labels, dfsan_label *ret_label,
                         dfsan_origin *va_origins, dfsan_origin *ret_origin,
                         va_list ap, SprintfLogCtx *log_ctx = nullptr) {
  // Save the initial va_labels pointer so we can compute which variadic
  // argument index we are at via pointer arithmetic (no index needed in ctx).
  const dfsan_label *va_labels_start = va_labels;
  Formatter formatter(str, fmt, size);

  while (*formatter.fmt_cur) {
    formatter.fmt_start = formatter.fmt_cur;
    formatter.width = -1;
    int retval = 0;

    if (*formatter.fmt_cur != '%') {
      // Ordinary character. Consume all the characters until a '%' or the end
      // of the string.
      for (; *(formatter.fmt_cur + 1) && *(formatter.fmt_cur + 1) != '%';
           ++formatter.fmt_cur) {}
      retval = formatter.format();
      dfsan_set_label(0, formatter.str_cur(),
                      formatter.num_written_bytes(retval));
    } else {
      // Conversion directive. Consume all the characters until a conversion
      // specifier or the end of the string.
      bool end_fmt = false;
      for (; *formatter.fmt_cur && !end_fmt; ) {
        switch (*++formatter.fmt_cur) {
        case 'd':
        case 'i':
        case 'o':
        case 'u':
        case 'x':
        case 'X':
          switch (*(formatter.fmt_cur - 1)) {
          case 'h':
            // Also covers the 'hh' case (since the size of the arg is still
            // an int).
            retval = formatter.format(va_arg(ap, int));
            break;
          case 'l':
            if (formatter.fmt_cur - formatter.fmt_start >= 2 &&
                *(formatter.fmt_cur - 2) == 'l') {
              retval = formatter.format(va_arg(ap, long long int));
            } else {
              retval = formatter.format(va_arg(ap, long int));
            }
            break;
          case 'q':
            retval = formatter.format(va_arg(ap, long long int));
            break;
          case 'j':
            retval = formatter.format(va_arg(ap, intmax_t));
            break;
          case 'z':
          case 't':
            retval = formatter.format(va_arg(ap, size_t));
            break;
          default:
            retval = formatter.format(va_arg(ap, int));
          }
          // Record a segment for %d/%i/%x/%X so the parser can model the
          // integer-to-string conversion symbolically.
          //
          // Limitation: only unpadded and zero-padded (%0Nd, %02x) formats are
          // modeled correctly.  Space-padded formats (%Nd without a leading
          // zero) are NOT supported: the padding spaces would be covered by the
          // digit model, which would assign '0' to those positions instead of
          // ' '.  Space-padding support is deferred.
          //
          // Limitation: the alternate-form flag (%#x / %#X) is NOT supported.
          // That flag prepends "0x"/"0X" before the hex digits; the current
          // model does not account for those prefix bytes.
          {
            char fc = *formatter.fmt_cur;
            if (log_ctx &&
                (fc == 'd' || fc == 'i' || fc == 'x' || fc == 'X') &&
                log_ctx->n_int_segs < SprintfLogCtx::kMaxSegs) {
              size_t seg_len = formatter.num_written_bytes(retval);
              if (seg_len > 0) {
                u32 va_idx = (u32)(va_labels - va_labels_start);
                // Negative sign only applies to signed decimal (%d/%i).
                u8 is_neg = ((fc == 'd' || fc == 'i') &&
                             str[formatter.str_off] == '-') ? 1 : 0;
                SprintfIntSeg &seg = log_ctx->int_segs[log_ctx->n_int_segs++];
                // dest_offset and len skip any leading '-' for negative %d/%i.
                seg.dest_offset = (u32)formatter.str_off + is_neg;
                seg.len         = (u32)seg_len - is_neg;
                seg.arg_num     = log_ctx->first_va_arg_num + va_idx;
                seg.is_negative = is_neg;
                seg.fmt_char    = (u8)fc;
              }
            }
          }
          if (va_origins == nullptr)
            dfsan_set_label(*va_labels++, formatter.str_cur(),
                            formatter.num_written_bytes(retval));
          else
            dfsan_set_label_origin(*va_labels++, *va_origins++,
                                   formatter.str_cur(),
                                   formatter.num_written_bytes(retval));
          end_fmt = true;
          break;

        case 'a':
        case 'A':
        case 'e':
        case 'E':
        case 'f':
        case 'F':
        case 'g':
        case 'G':
          if (*(formatter.fmt_cur - 1) == 'L') {
            retval = formatter.format(va_arg(ap, long double));
          } else {
            retval = formatter.format(va_arg(ap, double));
          }
          if (va_origins == nullptr)
            dfsan_set_label(*va_labels++, formatter.str_cur(),
                            formatter.num_written_bytes(retval));
          else
            dfsan_set_label_origin(*va_labels++, *va_origins++,
                                   formatter.str_cur(),
                                   formatter.num_written_bytes(retval));
          end_fmt = true;
          break;

        case 'c':
          retval = formatter.format(va_arg(ap, int));
          if (va_origins == nullptr)
            dfsan_set_label(*va_labels++, formatter.str_cur(),
                            formatter.num_written_bytes(retval));
          else
            dfsan_set_label_origin(*va_labels++, *va_origins++,
                                   formatter.str_cur(),
                                   formatter.num_written_bytes(retval));
          end_fmt = true;
          break;

        case 's': {
          char *arg = va_arg(ap, char *);
          size_t offset_before = formatter.str_off;
          retval = formatter.format(arg);
          if (log_ctx && log_ctx->n_str_segs < SprintfLogCtx::kMaxSegs) {
            size_t seg_len = formatter.num_written_bytes(retval);
            if (seg_len > 0) {
              SprintfStrSeg &seg = log_ctx->str_segs[log_ctx->n_str_segs++];
              seg.src_addr    = (u64)(uptr)arg;
              seg.dest_offset = (u32)offset_before;
              seg.len         = (u32)seg_len;
            }
          }
          if (va_origins) {
            va_origins++;
            dfsan_mem_origin_transfer(formatter.str_cur(), arg,
                                      formatter.num_written_bytes(retval));
          }
          va_labels++;
          dfsan_mem_shadow_transfer(formatter.str_cur(), arg,
                                    formatter.num_written_bytes(retval));
          end_fmt = true;
          break;
        }

        case 'p':
          retval = formatter.format(va_arg(ap, void *));
          if (va_origins == nullptr)
            dfsan_set_label(*va_labels++, formatter.str_cur(),
                            formatter.num_written_bytes(retval));
          else
            dfsan_set_label_origin(*va_labels++, *va_origins++,
                                   formatter.str_cur(),
                                   formatter.num_written_bytes(retval));
          end_fmt = true;
          break;

        case 'n': {
          int *ptr = va_arg(ap, int *);
          *ptr = (int)formatter.str_off;
          va_labels++;
          if (va_origins)
            va_origins++;
          dfsan_set_label(0, ptr, sizeof(ptr));
          end_fmt = true;
          break;
        }

        case '%':
          retval = formatter.format();
          dfsan_set_label(0, formatter.str_cur(),
                          formatter.num_written_bytes(retval));
          end_fmt = true;
          break;

        case '*':
          formatter.width = va_arg(ap, int);
          va_labels++;
          if (va_origins)
            va_origins++;
          break;

        default:
          break;
        }
      }
    }

    if (retval < 0) {
      return retval;
    }

    formatter.fmt_cur++;
    formatter.str_off += retval;
  }

  *ret_label = 0;
  if (ret_origin)
    *ret_origin = 0;

  // Number of bytes written in total.
  return formatter.str_off;
}

// Scans a chunk either a constant string or a single format directive (e.g.,
// '%.3f').
struct Scanner {
  Scanner(char *str_, const char *fmt_, size_t size_)
      : str(str_),
        str_off(0),
        size(size_),
        fmt_start(fmt_),
        fmt_cur(fmt_),
        width(-1),
        num_scanned(0),
        skip(false) {}

  // Consumes a chunk of ordinary characters.
  // Returns number of matching ordinary characters.
  // Returns -1 if the match failed.
  // In format strings, a space will match multiple spaces.
  int check_match_ordinary() {
    char *tmp_fmt = build_format_string_with_n();
    int read_count = -1;
    sscanf(str + str_off, tmp_fmt, &read_count);
    free(tmp_fmt);
    if (read_count > 0) {
      str_off += read_count;
    }
    return read_count;
  }

  int scan() {
    char *tmp_fmt = build_format_string_with_n();
    int read_count = 0;
    int retval = sscanf(str + str_off, tmp_fmt, &read_count);
    free(tmp_fmt);
    if (retval > 0) {
      num_scanned += retval;
    }
    return read_count;
  }

  template <typename T>
  int scan(T arg) {
    char *tmp_fmt = build_format_string_with_n();
    int read_count = 0;
    int retval = sscanf(str + str_off, tmp_fmt, arg, &read_count);
    free(tmp_fmt);
    if (retval > 0) {
      num_scanned += retval;
    }
    return read_count;
  }

  // Adds %n onto current format string to measure length.
  char *build_format_string_with_n() {
    size_t fmt_size = fmt_cur - fmt_start + 1;
    // +2 for %n, +1 for \0
    char *new_fmt = (char *)malloc(fmt_size + 2 + 1);
    assert(new_fmt);
    internal_memcpy(new_fmt, fmt_start, fmt_size);
    new_fmt[fmt_size] = '%';
    new_fmt[fmt_size + 1] = 'n';
    new_fmt[fmt_size + 2] = '\0';
    return new_fmt;
  }

  char *str_cur() { return str + str_off; }

  size_t num_written_bytes(int retval) {
    if (retval < 0) {
      return 0;
    }

    size_t num_avail = str_off < size ? size - str_off : 0;
    if (num_avail == 0) {
      return 0;
    }

    size_t num_written = retval;
    // A return value of {v,}snprintf of size or more means that the output was
    // truncated.
    if (num_written >= num_avail) {
      num_written -= num_avail;
    }

    return num_written;
  }

  char *str;
  size_t str_off;
  size_t size;
  const char *fmt_start;
  const char *fmt_cur;
  int width;
  int num_scanned;
  bool skip;
};

// This function is an inverse of format_buffer: we take the input buffer,
// scan it in search for format strings and store the results in the varargs.
// The labels are propagated from the input buffer to the varargs.
static int scan_buffer(char *str, size_t size, const char *fmt,
                       dfsan_label *va_labels, dfsan_label *ret_label,
                       dfsan_origin *str_origin, dfsan_origin *ret_origin,
                       va_list ap, SscanfLogCtx *log_ctx = nullptr,
                       size_t *bytes_consumed_out = nullptr) {
  Scanner scanner(str, fmt, size);
  while (*scanner.fmt_cur) {
    scanner.fmt_start = scanner.fmt_cur;
    scanner.width = -1;
    scanner.skip = false;
    int read_count = 0;
    void *dst_ptr = 0;
    size_t write_size = 0;
    if (*scanner.fmt_cur != '%') {
      // Ordinary character and spaces.
      // Consume all the characters until a '%' or the end of the string.
      for (; *(scanner.fmt_cur + 1) && *(scanner.fmt_cur + 1) != '%';
           ++scanner.fmt_cur) {
      }
      if (scanner.check_match_ordinary() < 0) {
        // The ordinary characters did not match.
        break;
      }
    } else {
      // Conversion directive. Consume all the characters until a conversion
      // specifier or the end of the string.
      bool end_fmt = false;
      for (; *scanner.fmt_cur && !end_fmt;) {
        switch (*++scanner.fmt_cur) {
          case 'd':
          case 'i':
          case 'o':
          case 'u':
          case 'x':
          case 'X':
            if (scanner.skip) {
              read_count = scanner.scan();
            } else {
              switch (*(scanner.fmt_cur - 1)) {
                case 'h':
                  // Also covers the 'hh' case (since the size of the arg is
                  // still an int).
                  dst_ptr = va_arg(ap, int *);
                  read_count = scanner.scan((int *)dst_ptr);
                  write_size = sizeof(int);
                  break;
                case 'l':
                  if (scanner.fmt_cur - scanner.fmt_start >= 2 &&
                      *(scanner.fmt_cur - 2) == 'l') {
                    dst_ptr = va_arg(ap, long long int *);
                    read_count = scanner.scan((long long int *)dst_ptr);
                    write_size = sizeof(long long int);
                  } else {
                    dst_ptr = va_arg(ap, long int *);
                    read_count = scanner.scan((long int *)dst_ptr);
                    write_size = sizeof(long int);
                  }
                  break;
                case 'q':
                  dst_ptr = va_arg(ap, long long int *);
                  read_count = scanner.scan((long long int *)dst_ptr);
                  write_size = sizeof(long long int);
                  break;
                case 'j':
                  dst_ptr = va_arg(ap, intmax_t *);
                  read_count = scanner.scan((intmax_t *)dst_ptr);
                  write_size = sizeof(intmax_t);
                  break;
                case 'z':
                case 't':
                  dst_ptr = va_arg(ap, size_t *);
                  read_count = scanner.scan((size_t *)dst_ptr);
                  write_size = sizeof(size_t);
                  break;
                default:
                  dst_ptr = va_arg(ap, int *);
                  read_count = scanner.scan((int *)dst_ptr);
                  write_size = sizeof(int);
              }
              // get the label associated with the string at the corresponding
              // place
              dfsan_label l = dfsan_read_label(
                  scanner.str_cur(), scanner.num_written_bytes(read_count));
              dfsan_set_label(l, dst_ptr, write_size);
              if (str_origin != nullptr) {
                dfsan_set_label(l, dst_ptr, write_size);
                size_t scan_count = scanner.num_written_bytes(read_count);
                size_t size = scan_count > write_size ? write_size : scan_count;
                dfsan_mem_origin_transfer(dst_ptr, scanner.str_cur(), size);
              }
              // Record a segment for %d/%i/%x/%X so the parser can model the
              // string-to-integer conversion symbolically.
              {
                char fc = *scanner.fmt_cur;
                if (log_ctx &&
                    (fc == 'd' || fc == 'i' || fc == 'x' || fc == 'X') &&
                    read_count > 0 &&
                    log_ctx->n_int_segs < SscanfLogCtx::kMaxSegs) {
                  u8 is_neg = ((fc == 'd' || fc == 'i') &&
                               str[scanner.str_off] == '-') ? 1 : 0;
                  ScanfIntSeg &seg = log_ctx->int_segs[log_ctx->n_int_segs++];
                  // src_offset and len skip any leading '-' for negative %d/%i.
                  seg.src_offset  = (u32)scanner.str_off + is_neg;
                  seg.len         = (u32)read_count - is_neg;
                  seg.dst_addr    = (u64)(uptr)dst_ptr;
                  seg.write_size  = (u8)write_size;
                  seg.is_negative = is_neg;
                  seg.fmt_char    = (u8)fc;
                }
              }
            }
            end_fmt = true;

            break;

          case 'a':
          case 'A':
          case 'e':
          case 'E':
          case 'f':
          case 'F':
          case 'g':
          case 'G':
            if (scanner.skip) {
              read_count = scanner.scan();
            } else {
              if (*(scanner.fmt_cur - 1) == 'L') {
                dst_ptr = va_arg(ap, long double *);
                read_count = scanner.scan((long double *)dst_ptr);
                write_size = sizeof(long double);
              } else if (*(scanner.fmt_cur - 1) == 'l') {
                dst_ptr = va_arg(ap, double *);
                read_count = scanner.scan((double *)dst_ptr);
                write_size = sizeof(double);
              } else {
                dst_ptr = va_arg(ap, float *);
                read_count = scanner.scan((float *)dst_ptr);
                write_size = sizeof(float);
              }
              dfsan_label l = dfsan_read_label(
                  scanner.str_cur(), scanner.num_written_bytes(read_count));
              dfsan_set_label(l, dst_ptr, write_size);
              if (str_origin != nullptr) {
                dfsan_set_label(l, dst_ptr, write_size);
                size_t scan_count = scanner.num_written_bytes(read_count);
                size_t size = scan_count > write_size ? write_size : scan_count;
                dfsan_mem_origin_transfer(dst_ptr, scanner.str_cur(), size);
              }
            }
            end_fmt = true;
            break;

          case 'c':
            if (scanner.skip) {
              read_count = scanner.scan();
            } else {
              dst_ptr = va_arg(ap, char *);
              read_count = scanner.scan((char *)dst_ptr);
              write_size = sizeof(char);
              dfsan_label l = dfsan_read_label(
                  scanner.str_cur(), scanner.num_written_bytes(read_count));
              dfsan_set_label(l, dst_ptr, write_size);
              if (str_origin != nullptr) {
                size_t scan_count = scanner.num_written_bytes(read_count);
                size_t size = scan_count > write_size ? write_size : scan_count;
                dfsan_mem_origin_transfer(dst_ptr, scanner.str_cur(), size);
              }
              if (log_ctx && read_count > 0 &&
                  log_ctx->n_str_segs < SscanfLogCtx::kMaxSegs) {
                ScanfStrSeg &seg = log_ctx->str_segs[log_ctx->n_str_segs++];
                seg.src_offset = (u32)scanner.str_off;
                seg.dst_addr   = (u64)(uptr)dst_ptr;
                seg.len        = (u32)scanner.num_written_bytes(read_count);
              }
            }
            end_fmt = true;
            break;

          case 's': {
            if (scanner.skip) {
              read_count = scanner.scan();
            } else {
              dst_ptr = va_arg(ap, char *);
              read_count = scanner.scan((char *)dst_ptr);
              if (1 == read_count) {
                // special case: we have parsed a single string and we need to
                // update read_count with the string size
                read_count = strlen((char *)dst_ptr);
              }
              if (log_ctx && read_count > 0 &&
                  log_ctx->n_str_segs < SscanfLogCtx::kMaxSegs) {
                ScanfStrSeg &seg = log_ctx->str_segs[log_ctx->n_str_segs++];
                seg.src_offset = (u32)scanner.str_off;
                seg.dst_addr   = (u64)(uptr)dst_ptr;
                seg.len        = (u32)scanner.num_written_bytes(read_count);
              }
              if (str_origin)
                dfsan_mem_origin_transfer(
                    dst_ptr, scanner.str_cur(),
                    scanner.num_written_bytes(read_count));
              va_labels++;
              dfsan_mem_shadow_transfer(dst_ptr, scanner.str_cur(),
                                        scanner.num_written_bytes(read_count));
            }
            end_fmt = true;
            break;
          }

          case 'p':
            if (scanner.skip) {
              read_count = scanner.scan();
            } else {
              dst_ptr = va_arg(ap, void *);
              read_count =
                  scanner.scan((int *)dst_ptr);  // note: changing void* to int*
                                                 // since we need to call sizeof
              write_size = sizeof(int);

              dfsan_label l = dfsan_read_label(
                  scanner.str_cur(), scanner.num_written_bytes(read_count));
              dfsan_set_label(l, dst_ptr, write_size);
              if (str_origin != nullptr) {
                dfsan_set_label(l, dst_ptr, write_size);
                size_t scan_count = scanner.num_written_bytes(read_count);
                size_t size = scan_count > write_size ? write_size : scan_count;
                dfsan_mem_origin_transfer(dst_ptr, scanner.str_cur(), size);
              }
            }
            end_fmt = true;
            break;

          case 'n': {
            if (!scanner.skip) {
              int *ptr = va_arg(ap, int *);
              *ptr = (int)scanner.str_off;
              *va_labels++ = 0;
              dfsan_set_label(0, ptr, sizeof(*ptr));
              if (str_origin != nullptr)
                *str_origin++ = 0;
            }
            end_fmt = true;
            break;
          }

          case '%':
            read_count = scanner.scan();
            end_fmt = true;
            break;

          case '*':
            scanner.skip = true;
            break;

          default:
            break;
        }
      }
    }

    if (read_count < 0) {
      // There was an error.
      return read_count;
    }

    scanner.fmt_cur++;
    scanner.str_off += read_count;
  }

  (void)va_labels; // Silence unused-but-set-parameter warning

  // The return count depends on the taint of consumed input bytes — any of
  // those bytes could determine whether an item parses successfully.
  if (log_ctx != nullptr) {
    *ret_label = dfsan_read_label(str, scanner.str_off);
  }
  if (ret_origin)
    *ret_origin = 0;

  if (bytes_consumed_out)
    *bytes_consumed_out = scanner.str_off;

  // Number of items scanned in total.
  return scanner.num_scanned;
}

extern "C" {
SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_sprintf(char *str, const char *format, dfsan_label str_label,
                   dfsan_label format_label, dfsan_label *va_labels,
                   dfsan_label *ret_label, ...) {
  va_list ap;
  va_start(ap, ret_label);
  SprintfLogCtx log_ctx;
  int ret = format_buffer(str, INT32_MAX, format, va_labels, ret_label, nullptr,
                          nullptr, ap,
                          __dfsan::should_log() ? &log_ctx : nullptr);
  if (ret > 0 && __dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_sprintf(my_id, (uptr)str, 0, (u64)ret,
                      log_ctx.str_segs, log_ctx.n_str_segs,
                      log_ctx.int_segs, log_ctx.n_int_segs);
  }
  va_end(ap);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_sprintf(char *str, const char *format, dfsan_label str_label,
                   dfsan_label format_label, dfsan_label *va_labels,
                   dfsan_label *ret_label, dfsan_origin str_origin,
                   dfsan_origin format_origin, dfsan_origin *va_origins,
                   dfsan_origin *ret_origin, ...) {
  va_list ap;
  va_start(ap, ret_origin);
  int ret = format_buffer(str, INT32_MAX, format, va_labels, ret_label,
                          va_origins, ret_origin, ap);
  va_end(ap);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_snprintf(char *str, size_t size, const char *format,
                    dfsan_label str_label, dfsan_label size_label,
                    dfsan_label format_label, dfsan_label *va_labels,
                    dfsan_label *ret_label, ...) {
  va_list ap;
  va_start(ap, ret_label);
  SprintfLogCtx log_ctx;
  log_ctx.first_va_arg_num = 8;
  int ret = format_buffer(str, size, format, va_labels, ret_label, nullptr,
                          nullptr, ap,
                          __dfsan::should_log() ? &log_ctx : nullptr);
  if (ret > 0 && __dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_sprintf(my_id, (uptr)str, 0, (u64)ret,
                      log_ctx.str_segs, log_ctx.n_str_segs,
                      log_ctx.int_segs, log_ctx.n_int_segs);
  }
  va_end(ap);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_snprintf(char *str, size_t size, const char *format,
                    dfsan_label str_label, dfsan_label size_label,
                    dfsan_label format_label, dfsan_label *va_labels,
                    dfsan_label *ret_label, dfsan_origin str_origin,
                    dfsan_origin size_origin, dfsan_origin format_origin,
                    dfsan_origin *va_origins, dfsan_origin *ret_origin, ...) {
  va_list ap;
  va_start(ap, ret_origin);
  int ret = format_buffer(str, size, format, va_labels, ret_label, va_origins,
                          ret_origin, ap);
  va_end(ap);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_sscanf(char *str, const char *format, dfsan_label str_label,
                  dfsan_label format_label, dfsan_label *va_labels,
                  dfsan_label *ret_label, ...) {
  va_list ap;
  va_start(ap, ret_label);
  SscanfLogCtx log_ctx;
  int ret = scan_buffer(str, ~0ul, format, va_labels, ret_label, nullptr,
                        nullptr, ap,
                        __dfsan::should_log() ? &log_ctx : nullptr);
  if (ret > 0 && __dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_sscanf(my_id, (uptr)str, (u32)ret,
                     log_ctx.str_segs, log_ctx.n_str_segs,
                     log_ctx.int_segs, log_ctx.n_int_segs);
  }
  va_end(ap);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_sscanf(char *str, const char *format, dfsan_label str_label,
                  dfsan_label format_label, dfsan_label *va_labels,
                  dfsan_label *ret_label, dfsan_origin str_origin,
                  dfsan_origin format_origin, dfsan_origin *va_origins,
                  dfsan_origin *ret_origin, ...) {
  va_list ap;
  va_start(ap, ret_origin);
  int ret = scan_buffer(str, ~0ul, format, va_labels, ret_label, &str_origin,
                        ret_origin, ap);
  va_end(ap);
  return ret;
}

WRAPPER_ALIAS(__isoc99_sscanf, sscanf)
WRAPPER_ALIAS(__isoc23_sscanf, sscanf)

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_fscanf(FILE *stream, const char *format,
                  dfsan_label stream_label, dfsan_label format_label,
                  dfsan_label *va_labels, dfsan_label *ret_label, ...) {
  off_t offset_before = ftello(stream);
  if (offset_before < 0) {
    // Stream not seekable; fall back without logging.
    va_list ap;
    va_start(ap, ret_label);
    int ret = vfscanf(stream, format, ap);
    va_end(ap);
    *ret_label = 0;
    return ret;
  }

  const size_t kTempSize = 4096;
  char temp_buf[kTempSize];
  size_t n = fread(temp_buf, 1, kTempSize, stream);

  // Taint temp_buf so scan_buffer propagates fread_label to output vars.
  __dfsan::dfsan_taint_input_range((uptr)temp_buf, n, (uptr)offset_before,
                                   fread_label);

  va_list ap;
  va_start(ap, ret_label);
  SscanfLogCtx log_ctx;
  size_t bytes_consumed = 0;
  int ret = scan_buffer(temp_buf, n, format, va_labels, ret_label,
                        nullptr, nullptr, ap,
                        __dfsan::should_log() ? &log_ctx : nullptr,
                        &bytes_consumed);
  va_end(ap);

  // Seek stream to the correct post-scan position.
  fseeko(stream, offset_before + (off_t)bytes_consumed, SEEK_SET);

  if (ret > 0 && __dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_fscanf(my_id, (u64)(uptr)stream, (u64)offset_before, (u32)ret,
                     log_ctx.str_segs, log_ctx.n_str_segs,
                     log_ctx.int_segs, log_ctx.n_int_segs);
  }
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_fscanf(FILE *stream, const char *format,
                  dfsan_label stream_label, dfsan_label format_label,
                  dfsan_label *va_labels, dfsan_label *ret_label,
                  dfsan_origin stream_origin, dfsan_origin format_origin,
                  dfsan_origin *va_origins, dfsan_origin *ret_origin, ...) {
  off_t offset_before = ftello(stream);
  if (offset_before < 0) {
    va_list ap;
    va_start(ap, ret_origin);
    int ret = vfscanf(stream, format, ap);
    va_end(ap);
    *ret_label = 0;
    if (ret_origin) *ret_origin = 0;
    return ret;
  }

  const size_t kTempSize = 4096;
  char temp_buf[kTempSize];
  size_t n = fread(temp_buf, 1, kTempSize, stream);

  __dfsan::dfsan_taint_input_range((uptr)temp_buf, n, (uptr)offset_before,
                                   fread_label);

  va_list ap;
  va_start(ap, ret_origin);
  size_t bytes_consumed = 0;
  int ret = scan_buffer(temp_buf, n, format, va_labels, ret_label,
                        va_origins, ret_origin, ap,
                        /*log_ctx=*/nullptr, &bytes_consumed);
  va_end(ap);

  fseeko(stream, offset_before + (off_t)bytes_consumed, SEEK_SET);
  return ret;
}

WRAPPER_ALIAS(__isoc99_fscanf, fscanf)

SANITIZER_INTERFACE_ATTRIBUTE
int __dfsw_scanf(const char *format,
                 dfsan_label format_label,
                 dfsan_label *va_labels, dfsan_label *ret_label, ...) {
  off_t offset_before = ftello(stdin);
  if (offset_before < 0) {
    // stdin not seekable; fall back without logging.
    va_list ap;
    va_start(ap, ret_label);
    int ret = vscanf(format, ap);
    va_end(ap);
    *ret_label = 0;
    return ret;
  }

  const size_t kTempSize = 4096;
  char temp_buf[kTempSize];
  size_t n = fread(temp_buf, 1, kTempSize, stdin);

  __dfsan::dfsan_taint_input_range((uptr)temp_buf, n, (uptr)offset_before,
                                   scanf_label);

  va_list ap;
  va_start(ap, ret_label);
  SscanfLogCtx log_ctx;
  size_t bytes_consumed = 0;
  int ret = scan_buffer(temp_buf, n, format, va_labels, ret_label,
                        nullptr, nullptr, ap,
                        __dfsan::should_log() ? &log_ctx : nullptr,
                        &bytes_consumed);
  va_end(ap);

  fseeko(stdin, offset_before + (off_t)bytes_consumed, SEEK_SET);

  if (ret > 0 && __dfsan::should_log()) {
    u64 my_id = __dfsan_op_id_tls;
    dfsan_log_scanf(my_id, (u64)offset_before, (u32)ret,
                    log_ctx.str_segs, log_ctx.n_str_segs,
                    log_ctx.int_segs, log_ctx.n_int_segs);
  }
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
int __dfso_scanf(const char *format,
                 dfsan_label format_label,
                 dfsan_label *va_labels, dfsan_label *ret_label,
                 dfsan_origin format_origin,
                 dfsan_origin *va_origins, dfsan_origin *ret_origin, ...) {
  off_t offset_before = ftello(stdin);
  if (offset_before < 0) {
    va_list ap;
    va_start(ap, ret_origin);
    int ret = vscanf(format, ap);
    va_end(ap);
    *ret_label = 0;
    if (ret_origin) *ret_origin = 0;
    return ret;
  }

  const size_t kTempSize = 4096;
  char temp_buf[kTempSize];
  size_t n = fread(temp_buf, 1, kTempSize, stdin);

  __dfsan::dfsan_taint_input_range((uptr)temp_buf, n, (uptr)offset_before,
                                   scanf_label);

  va_list ap;
  va_start(ap, ret_origin);
  size_t bytes_consumed = 0;
  int ret = scan_buffer(temp_buf, n, format, va_labels, ret_label,
                        va_origins, ret_origin, ap,
                        /*log_ctx=*/nullptr, &bytes_consumed);
  va_end(ap);

  fseeko(stdin, offset_before + (off_t)bytes_consumed, SEEK_SET);
  return ret;
}

WRAPPER_ALIAS(__isoc99_scanf, scanf)
WRAPPER_ALIAS(__isoc23_scanf, scanf)

SANITIZER_INTERFACE_ATTRIBUTE
struct tm *__dfsw_gmtime(const time_t *timep, dfsan_label timep_label,
                         dfsan_label *ret_label) {
  struct tm *ret = gmtime(timep);
  *ret_label = 0;
  if (!should_log() || !ret)
    return ret;
  dfsan_label val_label = dfsan_read_label(timep, sizeof(time_t));
  if (!val_label)
    return ret;
  u64 my_id = __dfsan_op_id_tls;
  __dfsan::dfsan_log_gmtime(my_id, (u64)timep, (u64)ret, (s64)*timep,
                            ret->tm_sec, ret->tm_min, ret->tm_hour,
                            ret->tm_mday, ret->tm_mon, ret->tm_year,
                            ret->tm_wday, ret->tm_yday, ret->tm_isdst);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
struct tm *__dfso_gmtime(const time_t *timep, dfsan_label timep_label,
                         dfsan_label *ret_label, dfsan_origin timep_origin,
                         dfsan_origin *ret_origin) {
  *ret_origin = 0;
  return __dfsw_gmtime(timep, timep_label, ret_label);
}

SANITIZER_INTERFACE_ATTRIBUTE
time_t __dfsw_mktime(struct tm *tm, dfsan_label tm_label,
                     dfsan_label *ret_label) {
  // Capture field values and labels BEFORE mktime may normalize the struct.
  s32 sec = tm->tm_sec, min = tm->tm_min, hour = tm->tm_hour;
  s32 mday = tm->tm_mday, mon = tm->tm_mon, year = tm->tm_year;
  dfsan_label sec_l  = dfsan_read_label(&tm->tm_sec,  sizeof(int));
  dfsan_label min_l  = dfsan_read_label(&tm->tm_min,  sizeof(int));
  dfsan_label hour_l = dfsan_read_label(&tm->tm_hour, sizeof(int));
  dfsan_label mday_l = dfsan_read_label(&tm->tm_mday, sizeof(int));
  dfsan_label mon_l  = dfsan_read_label(&tm->tm_mon,  sizeof(int));
  dfsan_label year_l = dfsan_read_label(&tm->tm_year, sizeof(int));

  time_t ret = mktime(tm);
  *ret_label = 0;

  if (!should_log())
    return ret;
  if (!sec_l && !min_l && !hour_l && !mday_l && !mon_l && !year_l)
    return ret;

  u64 my_id = __dfsan_op_id_tls;
  __dfsan::dfsan_log_mktime(my_id, (u64)tm, (s64)ret,
                            sec, min, hour, mday, mon, year);
  return ret;
}

SANITIZER_INTERFACE_ATTRIBUTE
time_t __dfso_mktime(struct tm *tm, dfsan_label tm_label,
                     dfsan_label *ret_label, dfsan_origin tm_origin,
                     dfsan_origin *ret_origin) {
  *ret_origin = 0;
  return __dfsw_mktime(tm, tm_label, ret_label);
}

static void BeforeFork() {
  StackDepotLockBeforeFork();
  ChainedOriginDepotLockBeforeFork();
}

static void AfterFork(bool fork_child) {
  ChainedOriginDepotUnlockAfterFork(fork_child);
  StackDepotUnlockAfterFork(fork_child);
}

SANITIZER_INTERFACE_ATTRIBUTE
pid_t __dfsw_fork(dfsan_label *ret_label) {
  *ret_label = 0;

  if (!should_log()) {
    return fork();
  }

  // Flush the buffer before we do the fork to be super safe
  __dfsan::dfsan_log_dump_buffer();

  // Obtain locks to ensure the calling thread holds them before fork
  __dfsan::__dfsan_log_mutex.Lock();
  __dfsan::__dfsan_flush_mutex.Lock();

  pid_t id = fork();

  __dfsan::__dfsan_flush_mutex.Unlock();
  __dfsan::__dfsan_log_mutex.Unlock();

  // If fork failed or we're the parent there's nothing left to do.
  if (id != 0) {
    return id;
  }

  // Child process: Disable logging from now on.
  // See dfsan_log.cpp for details on how this hack works.
  __dfsan::dfsan_stop_logging();

  return id;
}

SANITIZER_INTERFACE_ATTRIBUTE
pid_t __dfso_fork(dfsan_label *ret_label, dfsan_origin *ret_origin) {
  BeforeFork();
  pid_t pid = __dfsw_fork(ret_label);
  AfterFork(/* fork_child= */ pid == 0);
  return pid;
}

SANITIZER_INTERFACE_ATTRIBUTE void
__dfsw_longjmp(jmp_buf env, int value, dfsan_label env_label,
               dfsan_label value_label, dfsan_label *ret_label) {
  if (should_log()) {
    assert(value_label == 0 && "FIXME: Taint propagation on longjmp values "
           "currently unsupported");

    u64 jmp_buf_addr = (__sanitizer::u64)env;
    dfsan_log_longjmp(jmp_buf_addr);
  }

  longjmp(env, value);
}

SANITIZER_INTERFACE_ATTRIBUTE void
__dfsw___siglongjmp(sigjmp_buf env, int value, dfsan_label env_label,
                    dfsan_label value_label, dfsan_label *ret_label) {
  if (should_log()) {
    assert(value_label == 0 && "FIXME: Taint propagation on __siglongjmp "
           "values currently unsupported");

    u64 jmp_buf_addr = (__sanitizer::u64)env;
    dfsan_log_longjmp(jmp_buf_addr);
  }

  siglongjmp(env, value);
}

// Default empty implementations (weak). Users should redefine them.
SANITIZER_INTERFACE_WEAK_DEF(void, __sanitizer_cov_trace_pc_guard, u32 *) {}
SANITIZER_INTERFACE_WEAK_DEF(void, __sanitizer_cov_trace_pc_guard_init, u32 *,
                             u32 *) {}
SANITIZER_INTERFACE_WEAK_DEF(void, __sanitizer_cov_pcs_init, const uptr *beg,
                             const uptr *end) {}
SANITIZER_INTERFACE_WEAK_DEF(void, __sanitizer_cov_trace_pc_indir, void) {}

SANITIZER_INTERFACE_WEAK_DEF(void, __dfsw___sanitizer_cov_trace_cmp, void) {}
SANITIZER_INTERFACE_WEAK_DEF(void, __dfsw___sanitizer_cov_trace_cmp1, void) {}
SANITIZER_INTERFACE_WEAK_DEF(void, __dfsw___sanitizer_cov_trace_cmp2, void) {}
SANITIZER_INTERFACE_WEAK_DEF(void, __dfsw___sanitizer_cov_trace_cmp4, void) {}
SANITIZER_INTERFACE_WEAK_DEF(void, __dfsw___sanitizer_cov_trace_cmp8, void) {}
SANITIZER_INTERFACE_WEAK_DEF(void, __dfsw___sanitizer_cov_trace_const_cmp1,
                             void) {}
SANITIZER_INTERFACE_WEAK_DEF(void, __dfsw___sanitizer_cov_trace_const_cmp2,
                             void) {}
SANITIZER_INTERFACE_WEAK_DEF(void, __dfsw___sanitizer_cov_trace_const_cmp4,
                             void) {}
SANITIZER_INTERFACE_WEAK_DEF(void, __dfsw___sanitizer_cov_trace_const_cmp8,
                             void) {}
SANITIZER_INTERFACE_WEAK_DEF(void, __dfsw___sanitizer_cov_trace_switch, void) {}
}  // extern "C"
