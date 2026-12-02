#include <sanitizer/dfsan_interface.h>
#include <stdio.h>
#include <stdlib.h>

struct Foo {
  int a;
  int b;
  int c;
};

/* A global of shape `{ ptr }` (struct containing one pointer field). The
 * DFSan instrumentation pass's logGlobals() only emits ALLOC records for
 * globals whose layout contains an ArrayType; this shape is skipped, so
 * the parser will not find an ALLOC for @_ZL5g_hdr.
 *
 * `volatile` on the pointer field prevents LLVM's global-opt /
 * mem-to-reg from folding the store/load pair through a register — we
 * need the load `load ptr, ptr @_ZL5g_hdr` to actually survive into main
 * so that its result feeds touch() directly (the very pattern that
 * triggered the mavlink FATAL in `_ZNKSt14default_deleteIN3mav...Ev`). */
struct Holder {
  Foo *volatile p;
};
static Holder g_hdr;

__attribute__((noinline)) int touch(Foo *p) {
  return p->a + p->b + p->c;
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");
  int x = 0;
  fread(&x, sizeof(x), 1, f);
  fclose(f);

  // Construct a Foo whose fields are tainted, but store its pointer into
  // the global without tainting the pointer itself. At runtime the load of
  // g_hdr.p therefore has shadow=0, so dfsan_log_load takes its early
  // return ("if (!label && !addr_label) return") and the parser never
  // builds a LoadOp for it. The caller still writes the load's static id
  // into __dfsan_arg_id_tls unconditionally, and the callee's prologue
  // calls dfsan_log_argument unconditionally — so argument__process fires
  // with a non-zero runtime_id, tries to build an expression for the
  // unlogged load, misses the OpsMap, walks the IR, and descends into the
  // load's pointer operand @_ZL5g_hdr — which is a struct-of-pointer shape
  // that the DFSan pass's logGlobals() skips because it contains no
  // ArrayType. No ALLOC record exists for it, so the parser hits the FATAL
  //   "Don't have an expression in module <id> for global @_ZL5g_hdr ...".
  g_hdr.p = new Foo{x, x * 2, x + 7};
  int y = touch(g_hdr.p);

  int n = (y > 50) ? 200 : 100;
  int *p = (int *)malloc(n * sizeof(int));
  for (int i = 0; i < n; ++i) p[i] = i + y;
  printf("p[%d]=%d y=%d\n", n - 1, p[n - 1], y);
  free(p);
  delete g_hdr.p;
  return 0;
}

/* Regression: the parser used to FATAL with
 *   "Don't have an expression in module <id> for global @g = global { ... }"
 * whenever an IR walk reached a non-constant global whose layout contains
 * no ArrayType. The DFSan instrumentation pass's logGlobals() only emits
 * ALLOC records for globals that contain an ArrayType; struct-of-pointer
 * shapes (std::unique_ptr is `{ { { ptr } } }`, plain holder structs are
 * `{ ptr }`, etc.) are silently skipped.
 *
 * The trigger in this test is the unconditional-arg-logging corner case
 * described inline in main(). The fix returns nullopt for these globals
 * so IrToZ3::visitValue falls through to the generic GlobalValue bv_const
 * base-address handling. The resulting `GVVar_<name>` symbol is a fresh
 * opaque bitvector that Z3 treats as an unconstrained base address — safe
 * for overflow reasoning since we never use the storage's contents
 * through this path (only its address). */

/* Set-up */
// RUN: %clangxx_dfsan -g %opt -mllvm -dfsan-rename-instrumented-fns=0 -std=c++20 -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/hello_world.dat > /dev/null

/* Check that the struct-of-pointer global shape survives into the
 * instrumented IR — this is the layout that used to trip the parser. */
// RUN: %clangxx_dfsan -g %opt -mllvm -dfsan-rename-instrumented-fns=0 -std=c++20 -S -emit-llvm %s -o - | FileCheck %s

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -scev -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -scev -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

// CHECK: @_ZL5g_hdr{{.*}} = internal{{.*}}global
// CHECK: load volatile ptr, ptr @_ZL5g_hdr
