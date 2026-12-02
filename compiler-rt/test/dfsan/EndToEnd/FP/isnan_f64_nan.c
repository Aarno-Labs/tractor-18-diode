#include <math.h>
#include <stdio.h>
#include <string.h>

#define BUFFER_SIZE 25

char global_buf[100];
char fbuf[BUFFER_SIZE];
double input_double;

__attribute__((noinline)) void use(char *buf) {
  printf("accessing buf: %s\n", buf);
}

__attribute__((noinline)) void func(double f, char *buf) {
  volatile int sz; // Volatile to force a `branch` in IR
  sz = 5;

  if (isnan(f)) {
    sz = 1;
  }

  printf("sz: %d\n", sz);

  memcpy(global_buf, buf, sz);
}

int main(int argc, char **argv) {
  memset(fbuf, 1, BUFFER_SIZE);
  FILE *f = fopen(argv[1], "rb");
  fread(&input_double, sizeof(input_double), 1, f);
  fread(fbuf, 1, BUFFER_SIZE, f);
  fclose(f);

  func(input_double, fbuf);

  use(fbuf);

  return 0;
}

/* isnan on a tainted 64-bit double whose concrete value is a quiet NaN.
 * Exercises the minimal FP path in the parser for the binary64 width: an
 * `fcmp uno` on a tainted double whose result feeds a conditional branch.
 * The symbolic constraint is the same bit-level formula as the f32 case,
 * but widened to the f64 absolute-value and exponent masks. */

/* IR checks: once minimal FP support lands, the instrumented `func.dfsan`
 * must load the double shadow from `__dfsan_arg_tls`, emit the `fcmp uno`
 * on the tainted argument, and hand that fcmp result to `dfsan_log_branch`. */
// RUN: %clang_dfsan %opt -S -emit-llvm -o - %s | FileCheck %s

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/nan_f64.dat > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -memtransfer -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -memtransfer -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

// CHECK-LABEL: define {{.*}} @func.dfsan(double
// CHECK: load i8, ptr @__dfsan_arg_tls
// CHECK: %[[FCMP:[0-9]+]] = fcmp uno double %f
// CHECK: call {{.*}} @dfsan_log_branch(i64 {{[0-9]+}}, i1 %[[FCMP]], i8 %{{[0-9]+}})

