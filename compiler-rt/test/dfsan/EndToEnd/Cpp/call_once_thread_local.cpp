#include <functional>
#include <mutex>
#include <stdio.h>
#include <stdlib.h>
#include <string>

static std::once_flag once_;
static int shared;

// noinline + heap-allocating body prevents call_once from being folded away,
// so libstdc++'s std::function wrapper is materialised and a store into
// @_ZSt15__once_callable (external thread_local) survives into the IR.
__attribute__((noinline)) std::function<void()> make_cb(int y) {
  return [y]() {
    std::string s = "hi_" + std::to_string(y);
    shared = (int)s.size() + y;
  };
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");
  int x = 0;
  fread(&x, sizeof(x), 1, f);
  fclose(f);

  auto cb = make_cb(x);
  std::call_once(once_, cb);

  int *p = (int *)malloc((shared > 50 ? 200 : 100) * sizeof(int));
  p[0] = 1;
  free(p);
  printf("shared=%d\n", shared);
  return 0;
}

/* Regression: the parser used to abort with
 *   "FATAL: Don't have an expression in module <id> for global
 *    @_ZSt15__once_callable = external thread_local ..."
 * whenever an IR walk reached a non-constant global that had no ALLOC record.
 * External / thread-local globals never get an ALLOC (externals have no
 * storage we track, thread-locals are resolved per-thread via
 * llvm.threadlocal.address). This test exercises that path via std::call_once
 * whose libstdc++ implementation stores the callable into @_ZSt15__once_callable
 * before dispatching through __once_proxy. */

/* Set-up */
// RUN: %clangxx_dfsan -g %opt -mllvm -dfsan-rename-instrumented-fns=0 -std=c++20 -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/hello_world.dat > /dev/null

/* Check that the external thread-local and the threadlocal.address intrinsic
 * are both present in the instrumented IR — this is the construct that used
 * to trip the parser's "Don't have an expression" abort. */
// RUN: %clangxx_dfsan -g %opt -mllvm -dfsan-rename-instrumented-fns=0 -std=c++20 -S -emit-llvm %s -o - | FileCheck %s

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -scev -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -scev -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

// CHECK: @_ZSt15__once_callable = external thread_local {{.*}}global ptr
// CHECK: call {{.*}} @llvm.threadlocal.address.p0(ptr {{.*}} @_ZSt15__once_callable)
