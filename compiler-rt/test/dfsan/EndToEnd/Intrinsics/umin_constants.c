#include <assert.h>
#include <stdio.h>
#include <stdint.h>

static char global_buf[100];

uint8_t __attribute__((noinline)) umin_intrinsic(uint8_t a, uint8_t b) {
  return (a < b) ? a : b;
}

uint8_t __attribute__((noinline)) get_x() {
  return 2;
}

uint8_t __attribute__((noinline)) get_y() {
  return 5;
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  uint8_t buf[2];
  fread(buf, sizeof(uint8_t), 2, f);

  uint8_t x = get_x();
  uint8_t y = get_y();

  // assert(x == 2 && "x is not expected value of 2");
  // assert(y == 5 && "y is not expected value of 5");

  fread(global_buf, 1, x * y, f);

  // assert(umin_intrinsic(x, y) == 2 && "umin(...) is not expected value of 2");
  printf("%c\n", global_buf[umin_intrinsic(x, y)]);

  fclose(f);
  return 0;
}

/* Constant operands test program for the umin intrinsic
 * Both operands to umin are constants. Should not be tainted nor produce a sink.
 */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/numbers.dat > /dev/null

/* Check that llvm.umax intrinsic is present in the bytecode */
// RUN: %clang_dfsan -g %opt -S -emit-llvm %s -o - | FileCheck %s

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index
// RUN: %validate_dict_calcs -r %S/Calcs/empty.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/empty.inlined.master.json -t %t.inlined.json

// CHECK-LABEL: define {{.*}} @umin_intrinsic
// CHECK-NOT:   select
// CHECK:       tail call i8 @llvm.umin.i8(i8 %a, i8 %b)
// CHECK-LABEL: define {{.*}} @main
// CHECK-NOT:   select
// CHECK:       tail call {{.*}} @umin_intrinsic
