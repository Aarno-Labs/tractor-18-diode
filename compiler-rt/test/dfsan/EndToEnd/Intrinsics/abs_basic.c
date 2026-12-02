#include <assert.h>
#include <stdio.h>
#include <stdint.h>

static char global_buf[100];

int8_t __attribute__((noinline)) abs_intrinsic(int8_t a) {
  return (a < 0) ? -a : a;
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  int8_t buf[2];
  fread(buf, sizeof(int8_t), 2, f);

  int8_t x = buf[0]; // -2
  int8_t y = buf[1]; // -5

  // assert(x == -2 && "x is not expected value of -2");
  // assert(y == -5 && "y is not expected value of -5");

  fread(global_buf, 1, x * y, f);

  // assert(abs_intrinsic(x) == 2 && "abs(...) is not expected value of 2");
  printf("%c\n", global_buf[abs_intrinsic(x)]);

  fclose(f);
  return 0;
}

/* Basic test program for the abs intrinsic
 * First input byte is tainted and an operand to abs.
 * Note that the input byte is negative for this test.
 */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/neg_numbers.dat > /dev/null

/* Check that intrinsic is present in the bytecode */
// RUN: %clang_dfsan -g %opt -S -emit-llvm %s -o - | FileCheck %s

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

// CHECK-LABEL: define {{.*}} @abs_intrinsic
// CHECK-NOT:   select
// CHECK:       tail call i8 @llvm.abs.i8(i8 %a, i1 false)
// CHECK-LABEL: define {{.*}} @main
// CHECK-NOT:   select
// CHECK:       tail call {{.*}} @abs_intrinsic
