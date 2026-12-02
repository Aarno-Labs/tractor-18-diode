#include <stdio.h>
#include <stdlib.h>

unsigned char *read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");
  unsigned char *buf = malloc(25);
  fread(buf, 1, 25, f);
  fclose(f);
  return buf;
}

int __attribute__((noinline)) search(const unsigned char *data, int len,
                                     unsigned char target) {
  for (int i = 0; i < len; i++) {
    if (data[i] == target)
      return i;
  }
  return -1;
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);
  int result = search(bytes, 10, 0xFF);
  printf("result = %d\n", result);
  free(bytes);
  return 0;
}

/* The loop has two exit edges: `i < len` (SCEV-friendly, concrete bound) and
 * the early-return `data[i] == target` (not SCEV-friendly because the exit
 * iteration depends on tainted data).  Previously the loop visitor would abort
 * on the first failed exit edge.  With the continue-on-failure fallback, the
 * SCEV-friendly edge is still found and the trip count resolves. */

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
