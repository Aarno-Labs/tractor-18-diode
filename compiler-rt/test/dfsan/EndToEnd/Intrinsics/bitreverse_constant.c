#include <assert.h>
#include <stdio.h>
#include <stdint.h>

static char global_buf[100];

uint8_t __attribute__((noinline)) bitreverse_intrinsic(uint8_t a) {
  return __builtin_bitreverse8(a);
}

uint8_t __attribute__((noinline)) get_z() {
  return 0xC0;
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  uint8_t buf[3];
  fread(buf, sizeof(int8_t), 3, f);

  uint8_t x = buf[0]; // 2
  uint8_t y = buf[1]; // 5
  uint8_t z = get_z();

  // assert(x == 2 && "x is not expected value of 2");
  // assert(y == 5 && "y is not expected value of 5");
  // assert(z == 0xC0 && "z is not expected value of 0xC0");

  fread(global_buf, 1, x * y, f);

  // assert(bitreverse_intrinsic(z) == 3
  //         && "bitreverse_intrinsic(...) is not expected value of 3");
  printf("%c\n", global_buf[bitreverse_intrinsic(z)]);

  fclose(f);
  return 0;
}

/* Constant operand test program for the bitreverse intrinsic
 * Should not be tainted nor produce a sink.
 */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/bitreverse_8bit.dat > /dev/null

/* Check that intrinsic is present in the bytecode */
// RUN: %clang_dfsan -g %opt -S -emit-llvm %s -o - | FileCheck %s

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index
// RUN: %validate_dict_calcs -r %S/Calcs/empty.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/empty.inlined.master.json -t %t.inlined.json

// CHECK-LABEL: define {{.*}} @bitreverse_intrinsic
// CHECK:       tail call i8 @llvm.bitreverse.i8(i8 %a)
// CHECK-LABEL: define {{.*}} @main
// CHECK:       tail call {{.*}} @bitreverse_intrinsic
