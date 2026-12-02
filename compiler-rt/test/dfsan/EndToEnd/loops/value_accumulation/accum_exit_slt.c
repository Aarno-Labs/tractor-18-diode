#include <stdio.h>
#include <stdlib.h>

unsigned char *read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");
  unsigned char *buf = malloc(25);
  fread(buf, 1, 25, f);
  fclose(f);
  return buf;
}

int __attribute__((noinline)) drain(const unsigned char *data, int len,
                                    char *out) {
  int pos = 20;
  for (int i = 0; i < len; i++) {
    if (data[i] > 0x80) {
      out[pos--] = 'd';
      out[pos--] = 'c';
      out[pos--] = 'b';
      out[pos--] = 'a';
    } else {
      out[pos--] = 'x';
    }
    if (pos < 0)
      return i;
  }
  return -1;
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);
  char out[24] = {0};
  int result = drain(bytes, 8, out);
  printf("result = %d\n", result);
  free(bytes);
  return 0;
}

/* Countdown accumulator using the position as a buffer index.  pos starts at
 * 20 and decreases by a tainted step (-4 or -1).  The exit condition `pos < 0`
 * should produce an icmp slt predicate. */

/* Verify the exit predicate in LLVM IR */
// RUN: %clang_dfsan %opt -S -emit-llvm -o - %s | FileCheck %s
// CHECK-LABEL: define {{.*}} @drain.dfsan(
// CHECK: icmp slt i32 %{{[a-z0-9.]+}}, 0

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
