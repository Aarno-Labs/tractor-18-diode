//===-- Inject.h ----------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file is a part of Aikido.
//
// Defines require macros, which are useful for reducing giant if statement
// nests
//
//===----------------------------------------------------------------------===//
#ifndef REQUIRE_H
#define REQUIRE_H
#include "stats.h"

#define DEBUG_RAW(raw_string) LLVM_DEBUG(errs() << raw_string)

#define require_void(stmt)                                                     \
  {                                                                            \
    if (!(stmt)) {                                                             \
      return;                                                                  \
    }                                                                          \
  }

// Don't use these for real errors -- the messages are debug only
#define require_void_msg(stmt, msg)                                            \
  {                                                                            \
    if (!(stmt)) {                                                             \
      DEBUG_RAW(msg);                                                          \
      return;                                                                  \
    }                                                                          \
  }

#define require_stat(stmt, stat, else)                                         \
  {                                                                            \
    if (!(stmt)) {                                                             \
      incStat(stat);                                                           \
      return else;                                                             \
    }                                                                          \
  }

#define require(stmt, else)                                                    \
  {                                                                            \
    if (!(stmt)) {                                                             \
      return else;                                                             \
    }                                                                          \
  }

// Don't use these for real errors -- the messages are debug only
#define require_msg(stmt, msg, else)                                           \
  {                                                                            \
    if (!(stmt)) {                                                             \
      DEBUG_RAW(msg);                                                          \
      return else;                                                             \
    }                                                                          \
  }

#define require_cont(stmt)                                                     \
  {                                                                            \
    if (!(stmt)) {                                                             \
      continue;                                                                \
    }                                                                          \
  }

// Don't use these for real errors -- the messages are debug only
#define require_cont_msg(stmt, msg)                                            \
  {                                                                            \
    if (!(stmt)) {                                                             \
      DEBUG_RAW(msg);                                                          \
      continue;                                                                \
    }                                                                          \
  }

#endif
