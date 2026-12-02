#include <stdio.h>
#include <stdlib.h>

unsigned char *read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");
  unsigned char *buf = malloc(25);
  fread(buf, 1, 25, f);
  fclose(f);
  return buf;
}

int __attribute__((noinline)) fill(const unsigned char *data, unsigned len,
                                   char *buf) {
  unsigned idx = 0;
  for (unsigned i = 0; i < len; i++) {
    if (data[i] == 0x00) {
      buf[idx++] = 'Z';
      buf[idx++] = 'E';
      buf[idx++] = 'R';
    } else {
      buf[idx++] = data[i];
    }
    if (idx >= 10u)
      return -1;
  }
  return (int)idx;
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);
  char buf[16] = {0};
  int result = fill(bytes, 6, buf);
  printf("result = %d\n", result);
  free(bytes);
  return 0;
}

/* Unsigned accumulator with unsigned comparison.  The exit check `idx >= 10u`
 * uses unsigned types throughout, so the IR comparison should be an unsigned
 * predicate (ugt after canonicalization of >= to >).  Returning -1 for overflow
 * vs idx for normal exit forces LLVM to keep separate exit blocks. */

/* Verify the exit predicate in LLVM IR */
// RUN: %clang_dfsan %opt -S -emit-llvm -o - %s | FileCheck %s
// CHECK-LABEL: define {{.*}} @fill.dfsan(
// CHECK: icmp ugt i32 %{{[a-z0-9.]+}}, 9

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
