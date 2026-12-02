#include <assert.h>
#include <stdio.h>
#include <stdint.h>

static char global_buf[100];

uint8_t __attribute__((noinline)) ctpop_intrinsic(uint8_t a) {
  return __builtin_popcount(a);
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  uint8_t buf[3];
  fread(buf, sizeof(int8_t), 3, f);

  uint8_t x = buf[0]; // 2
  uint8_t y = buf[1]; // 5

  // assert(x == 2 && "x is not expected value of 2");
  // assert(y == 5 && "y is not expected value of 5");
  
  uint8_t z = buf[2]; // 0x95 - (after ctpop) -> 4

  // assert(z == 0x95 && "z is not expected value of 0x95");

  fread(global_buf, 1, x * y, f);

  // assert(ctpop_intrinsic(z) == 4 &&
  //         "ctpop_intrinsic(...) is not expected value of 4");
  printf("%c\n", global_buf[ctpop_intrinsic(z)]);

  fclose(f);
  return 0;
}

/* Basic 8-bit test program for the ctpop intrinsic
 * Input byte is tainted and an operand to ctpop.
 */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/ctpop_8bit.dat > /dev/null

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

// CHECK-LABEL: define {{.*}} @ctpop_intrinsic
// CHECK:       tail call range(i8 0, 9) i8 @llvm.ctpop.i8(i8 %a)
// CHECK-LABEL: define {{.*}} @main
// CHECK:       tail call {{.*}} @ctpop_intrinsic
