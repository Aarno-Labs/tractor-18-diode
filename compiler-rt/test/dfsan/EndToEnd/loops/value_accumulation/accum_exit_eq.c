#include <stdio.h>
#include <stdlib.h>

unsigned char *read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");
  unsigned char *buf = malloc(25);
  fread(buf, 1, 25, f);
  fclose(f);
  return buf;
}

int __attribute__((noinline)) find_exact(const unsigned char *data, int len,
                                         char *out) {
  int pos = 0;
  for (int i = 0; i < len; i++) {
    if (data[i] & 0x01) {
      out[pos++] = 'a';
      out[pos++] = 'b';
    } else {
      out[pos++] = 'x';
    }
    if (pos == 12)
      return i;
  }
  return -1;
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);
  char out[16] = {0};
  int result = find_exact(bytes, 8, out);
  printf("result = %d\n", result);
  free(bytes);
  return 0;
}

/* Accumulator with equality exit: the loop exits when `pos == 12`.
 * This should produce an icmp eq predicate on the accumulator exit edge. */

/* Verify the exit predicate in LLVM IR */
// RUN: %clang_dfsan %opt -S -emit-llvm -o - %s | FileCheck %s
// CHECK-LABEL: define {{.*}} @find_exact.dfsan(
// CHECK: icmp eq i32 %{{[a-z0-9.]+}}, 12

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
