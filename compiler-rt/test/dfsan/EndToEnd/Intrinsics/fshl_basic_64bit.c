#include <assert.h>
#include <stdio.h>
#include <stdint.h>

static char global_buf[100];

uint64_t __attribute__((noinline)) fshl_intrinsic(uint64_t a) {
  return __builtin_rotateleft64(a, 4);
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  uint8_t buf[2];
  fread(buf, sizeof(uint8_t), 2, f);

  uint8_t x = buf[0]; // 8
  uint8_t y = buf[1]; // 8

  uint64_t z;
  fread(&z, sizeof(uint64_t), 1, f); // z=0x0000000000000001, rotl(1,4)=0x10=16

  fread(global_buf, 1, x * y, f);

  printf("%c\n", global_buf[fshl_intrinsic(z)]);

  fclose(f);
  return 0;
}

/* Basic 64-bit test program for the fshl intrinsic (via rotateleft64).
 * Input value is tainted; fshl operands are always logged.
 */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/fshl_64bit.dat > /dev/null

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

// CHECK-LABEL: define {{.*}} @fshl_intrinsic
// CHECK:       @llvm.fshl.i64(i64 %a,
// CHECK-LABEL: define {{.*}} @main
// CHECK:       tail call {{.*}} @fshl_intrinsic

