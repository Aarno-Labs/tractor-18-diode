//===-- dfsan_flags.inc -----------------------------------------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// DFSan runtime flags.
//
//===----------------------------------------------------------------------===//
#ifndef DFSAN_FLAG
# error "Define DFSAN_FLAG prior to including this file!"
#endif

// DFSAN_FLAG(Type, Name, DefaultValue, Description)
// See COMMON_FLAG in sanitizer_flags.inc for more details.

DFSAN_FLAG(bool, warn_unimplemented, false,
           "Whether to warn on unimplemented functions.")
DFSAN_FLAG(bool, warn_nonzero_labels, false,
           "Whether to warn on unimplemented functions.")
DFSAN_FLAG(
    // NOTE: DFSan has this true by default. We enable this because we do care
    // about the content of the strings as it pertains to our taint analysis.
    // Examples include `memchr` and `strlen` among several others.
    bool, strict_data_dependencies, false,
    "Whether to propagate labels only when there is an obvious data dependency"
    "(e.g., when comparing strings, ignore the fact that the output of the"
    "comparison might be data-dependent on the content of the strings). This"
    "applies only to the custom functions defined in 'custom.c'.")
DFSAN_FLAG(
     int, origin_history_size, Origin::kMaxDepth,
    "The limit of origin chain length. Non-positive values mean unlimited.")
DFSAN_FLAG(
     int, origin_history_per_stack_limit, 20000,
    "The limit of origin node's references count. "
    "Non-positive values mean unlimited.")
DFSAN_FLAG(int, store_context_size, 20,
           "The depth limit of origin tracking stack traces.")
DFSAN_FLAG(bool, check_origin_invariant, false,
           "Whether to check if the origin invariant holds.")
DFSAN_FLAG(bool, zero_in_malloc, true,
           "Whether to zero shadow space of new allocated memory.")
DFSAN_FLAG(bool, zero_in_free, true,
           "Whether to zero shadow space of deallocated memory.")
DFSAN_FLAG(bool, dont_generate_taint, false,
           "Don't generate taint on input functions (e.g. fread, read). You "
           "can use this as an easier way to reduce the impact of dfsan "
           "(instead of recompiling the app) in cases where you don't "
           "care about the taint information at all (e.g. when testing "
           "if an input file crashes a dfsan-compiled program")
// Branch ids (the dfsan.id of the conditional branch, comma-separated) whose
// direction is logged even when the condition is untainted.  A compare that
// succeeds returns a constant, so the branch on it leaves the trace; the
// flipper names the branch it is trying to flip here to see its direction.
DFSAN_FLAG(const char *, log_branch_ids, "",
           "Comma-separated branch ids logged (direction only) even when "
           "their condition carries no label.")
DFSAN_FLAG(const char *, trace_filename, "/tmp/dfsan_log.pb",
           "The path of the file where to log tainted instructions. By "
           "default this is /tmp/dfsan_log.pb.")
DFSAN_FLAG(const char *, taint_on, "",
           "If passed, taint will only be introduced in the named function")
DFSAN_FLAG(bool, should_taint_overreads, false,
           "Taint data on memtransfers where the source pointer or length "
           "are tainted and could become over reads")
DFSAN_FLAG(bool, warn_on_no_logging_wrapper, false,
            "Warn when a custom wrapper is called which doesn't have "
            "support for logging symbolic expressions. Turning this on "
            "is very verbose")
DFSAN_FLAG(bool, read_only_taint_sockets, false,
           "Only generate taint when doing read() on sockets. Note that if your "
           "app uses recv() to read network data then you should use taint_on=recv "
           "instead of using this option")
DFSAN_FLAG(int, output_fd, -1,
           "If >= 0, log only writes to this fd (tainted or not).")
