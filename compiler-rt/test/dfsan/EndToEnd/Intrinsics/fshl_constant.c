#include <assert.h>
#include <stdio.h>
#include <stdint.h>

static char global_buf[100];

uint32_t __attribute__((noinline)) fshl_intrinsic(uint32_t a) {
  return __builtin_rotateleft32(a, 4);
}

uint32_t __attribute__((noinline)) get_z() {
  return 0x00000001;
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  uint8_t buf[2];
  fread(buf, sizeof(uint8_t), 2, f);

  uint8_t x = buf[0]; // 8
  uint8_t y = buf[1]; // 8

  uint32_t z = get_z(); // 0x00000001 - (after rotl by 4) -> 0x10=16

  fread(global_buf, 1, x * y, f);

  printf("%c\n", global_buf[fshl_intrinsic(z)]);

  fclose(f);
  return 0;
}

/* Constant operand test program for the fshl intrinsic.
 * z is a compile-time constant (untainted), so fshl(z) is also untainted
 * and produces no sink.
 */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/fshl_32bit.dat > /dev/null

/* Check that intrinsic is present in the bytecode */
// RUN: %clang_dfsan -g %opt -S -emit-llvm %s -o - | FileCheck %s

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index
// RUN: %validate_dict_calcs -r %S/Calcs/empty.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/empty.inlined.master.json -t %t.inlined.json

// CHECK-LABEL: define {{.*}} @fshl_intrinsic
// CHECK:       @llvm.fshl.i32(i32 %a,
// CHECK-LABEL: define {{.*}} @main
// CHECK:       tail call {{.*}} @fshl_intrinsic

