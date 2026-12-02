#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sanitizer/dfsan_interface.h>

unsigned char* read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");

  unsigned char* buf = malloc(25);
  const int read1 = fread(buf, 1, 25, f);

  fclose(f);

  return buf;
}

//scev of buf[idx] = {{((%start * (5 + %height)) + %buf)<nsw>,+,(4 + %height)}<%for.body>,+,1}<%for.body7>
void __attribute__((noinline)) func(size_t start, size_t width, size_t height, char *buf) {
  for (size_t j = start; j < width; j++) {
    printf("\nj = %lu\n", j);
    for (size_t i = start; i < height; i++) {
      size_t idx = i + ((height + 4) * j);
      printf("buf[%lu] = %d\n", idx, buf[idx]);
    }
  }
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);

  char ns[27];
  for (int i = 0; i < 27; i++) {
    ns[i] = i;
  }

  func(bytes[16], bytes[17] + 3, bytes[18] + 5, ns);

  free(bytes);
  return 0;
}

/* Nested loops with an inner sink. The index of the sink relies on both loops
 * in a deterministic way, so we should get one sink which relies on both the
 * inner and outer loop */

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

