#include <assert.h>
#include <stdio.h>
#include <stdint.h>

static char global_buf[100];

int64_t __attribute__((noinline)) ctpop_intrinsic(int64_t a) {
  return __builtin_popcountll(a);
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  uint8_t buf[2];
  fread(buf, sizeof(int8_t), 2, f);

  uint8_t x = buf[0]; // 8
  uint8_t y = buf[1]; // 8

  // assert(x == 8 && "x is not expected value of 8");
  // assert(y == 8 && "y is not expected value of 8");
  
  // NOTE: bytes are read in as little-endian
  // For debugging, need to interpret literal bytes in reverse sequence
  // Though this detail does matter less for ctpop
  // Literal:        C5 75 D3 AF F6 D1 FD 97
  // Intended Value: 97 5D D1 F6 AF D3 75 C5 
  int64_t z;
  fread(&z, sizeof(int64_t), 1, f); // ctpop(z) = 40

  // assert(z == 0x975DD1F6AFD375C5 &&
  //         "z is not expected value of 0x975DD1F6AFD375C5");

  fread(global_buf, 1, x * y, f);

  // assert(ctpop_intrinsic(z) == 40 &&
  //         "ctpop_intrinsic(...) is not expected value of 40");
  printf("%c\n", global_buf[ctpop_intrinsic(z)]);

  fclose(f);
  return 0;
}

/* Basic 64-bit test program for the ctpop intrinsic
 * Input byte is tainted and an operand to ctpop.
 */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/ctpop_64bit.dat > /dev/null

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
// CHECK:       tail call range(i64 0, 65) i64 @llvm.ctpop.i64(i64 %a)
// CHECK-LABEL: define {{.*}} @main
// CHECK:       tail call {{.*}} @ctpop_intrinsic
