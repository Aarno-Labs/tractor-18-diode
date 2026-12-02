#include <assert.h>
#include <stdio.h>
#include <stdint.h>

static char global_buf[100];

int16_t __attribute__((noinline)) bswap_intrinsic(int16_t a) {
  return (int16_t)(
    ((a & 0x00FF) << 8) |
    ((a & 0xFF00) >> 8)
  );
}

uint16_t __attribute__((noinline)) get_z() {
  return 0x0300;
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  uint8_t buf[4];
  fread(buf, sizeof(int8_t), 4, f);

  uint8_t x = buf[0]; // 2
  uint8_t y = buf[1]; // 5

  // assert(x == 2 && "x is not expected value of 2");
  // assert(y == 5 && "y is not expected value of 5");

  uint16_t z = get_z(); // 0x03 0x00 - (after swap) -> 3

  // assert(z == 0x0300 && "z is not expected value of 0x0300");

  fread(global_buf, 1, x * y, f);

  // assert(bswap_intrinsic(z) == 3
  //         && "bswap_intrinsic(...) is not expected value of 3");
  printf("%c\n", global_buf[bswap_intrinsic(z)]);

  fclose(f);
  return 0;
}

/* Constant operand test program for the bswap intrinsic
 * Should not be tainted nor produce a sink.
 */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/bswap_16bit.dat > /dev/null

/* Check that intrinsic is present in the bytecode */
// RUN: %clang_dfsan -g %opt -S -emit-llvm %s -o - | FileCheck %s

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index
// RUN: %validate_dict_calcs -r %S/Calcs/empty.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/empty.inlined.master.json -t %t.inlined.json

// CHECK-LABEL: define {{.*}} @bswap_intrinsic
// CHECK:       tail call i16 @llvm.bswap.i16(i16 %a)
// CHECK-LABEL: define {{.*}} @main
// CHECK:       tail call {{.*}} @bswap_intrinsic
