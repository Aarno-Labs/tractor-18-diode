#include <stdio.h>
#include <stdlib.h>

unsigned char *read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");
  unsigned char *buf = malloc(25);
  fread(buf, 1, 25, f);
  fclose(f);
  return buf;
}

void __attribute__((noinline)) emit_high(char *out, int i) { out[i] = 'H'; }
void __attribute__((noinline)) emit_low(char *out, int i)  { out[i] = 'L'; }

int __attribute__((noinline)) fill(const unsigned char *data, int len,
                                   char *out) {
  int acc = -10;
  for (int i = 0; i < len; i++) {
    if (data[i] > 0x80) {
      emit_high(out, i);
      acc += 4;
    } else {
      emit_low(out, i);
      acc += 1;
    }
    if (acc > 5)
      return i;
  }
  return -1;
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);
  char out[16] = {0};
  int result = fill(bytes, 8, out);
  printf("result = %d\n", result);
  free(bytes);
  return 0;
}

/* Signed accumulator starting negative: acc starts at -10 and grows by a
 * tainted step (+4 or +1).  The exit condition `acc > 5` should produce an
 * icmp sgt predicate.  The noinline function calls prevent LLVM from converting
 * branches to select. */

/* Verify the exit predicate in LLVM IR */
// RUN: %clang_dfsan %opt -S -emit-llvm -o - %s | FileCheck %s
// CHECK-LABEL: define {{.*}} @fill.dfsan(
// CHECK: icmp sgt i32 %{{[a-z0-9.]+}}, 5

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/cwebp-0.6.0.png.SEEDFILE.png > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches -index
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
