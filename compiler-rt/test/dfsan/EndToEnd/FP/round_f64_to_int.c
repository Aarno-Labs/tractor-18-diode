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

struct timespec_like {
  int sec;
  int tenths;
};

struct timespec_like ts;

/* Shape of hdr_timespec_from_double() in hdr-histogram: split a tainted
 * double into whole seconds and a rounded fractional part, and store the
 * integer results into a struct. The round() lowers to llvm.round.f64 and
 * the store of `tenths` is the tainted write of int type. */
__attribute__((noinline)) void from_double(struct timespec_like *t,
                                           double value) {
  int seconds = (int)value;
  int tenths = (int)round((value - seconds) * 10);

  t->sec = seconds;
  t->tenths = tenths;
}

__attribute__((noinline)) void func(double value, char *buf) {
  from_double(&ts, value);

  printf("seconds: %d tenths: %d\n", ts.sec, ts.tenths);

  memcpy(global_buf, buf, ts.tenths);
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

/* round() on a tainted 64-bit double, cast to int and used as a memcpy
 * size. Before llvm.round.f64 was modeled, -fp made the parser build an
 * expression for the int write, fail at the intrinsic, and abort the whole
 * trace with "Failed to find an op for a tainted write" (the stored value
 * is an int, so the FP-type skip did not apply). The expression must now
 * contain fp.roundToIntegral with RNA (round half away from zero). */

/* IR check: the instrumented function must call llvm.round.f64 on the
 * tainted argument. */
// RUN: %clang_dfsan %opt -S -emit-llvm -o - %s | FileCheck %s

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/fractional_f64.dat > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -memtransfer -branches -fp
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -memtransfer -branches -fp --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

// CHECK-LABEL: define {{.*}} @from_double.dfsan(
// CHECK: call double @llvm.round.f64(double
