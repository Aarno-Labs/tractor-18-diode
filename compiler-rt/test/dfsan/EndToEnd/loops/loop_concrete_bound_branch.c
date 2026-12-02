#include <stdio.h>
#include <stdlib.h>

unsigned char *read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");
  unsigned char *buf = malloc(25);
  fread(buf, 1, 25, f);
  fclose(f);
  return buf;
}

void __attribute__((noinline)) log_high(int idx, unsigned char val) {
  printf("high[%d]: %u\n", idx, val);
}

void __attribute__((noinline)) process(const unsigned char *data, int len,
                                       unsigned char threshold) {
  for (int i = 0; i < len; i++) {
    if (data[i] > threshold)
      log_high(i, data[i]);
  }
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);
  process(bytes, 8, 0x80);
  free(bytes);
  return 0;
}

/* Like loop_concrete_bound, but with a tainted branch inside the loop body.
 * `len` is concrete (untainted), `threshold` is concrete, and each `data[i]`
 * is tainted.  The branch `data[i] > threshold` produces a symbolic condition
 * per iteration.  The noinline call prevents the branch from being lowered to
 * a select.  The concrete loop bound lets the loop visitor resolve the trip
 * count. */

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
