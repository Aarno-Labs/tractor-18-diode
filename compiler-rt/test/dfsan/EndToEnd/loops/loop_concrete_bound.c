#include <stdio.h>
#include <stdlib.h>

unsigned char *read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");
  unsigned char *buf = malloc(25);
  fread(buf, 1, 25, f);
  fclose(f);
  return buf;
}

int __attribute__((noinline)) sum(const unsigned char *data, int len) {
  int total = 0;
  for (int i = 0; i < len; i++) {
    total += data[i];
  }
  return total;
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);
  int result = sum(bytes, 10);
  printf("result = %d\n", result);
  free(bytes);
  return 0;
}

/* The loop bound `len` is a concrete (untainted) argument.  Previously,
 * untainted arguments were not logged, so the loop visitor could not resolve
 * the trip count.  With the concrete-loop-bound fallback, `len` is logged as
 * a concrete bv_val and the trip count resolves to 10. */

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/cwebp-0.6.0.png.SEEDFILE.png > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
