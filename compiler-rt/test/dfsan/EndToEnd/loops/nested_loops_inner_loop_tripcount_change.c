#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

unsigned char* read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");

  unsigned char* buf = malloc(25);
  const int read1 = fread(buf, 1, 25, f);

  fclose(f);

  return buf;
}


void __attribute__((noinline)) func(size_t i, size_t size, int *buf) {
  size_t x = i;
  for (size_t j = 0; j < size-2; j++) {
    printf("\nj = %lu\n", j);
    for (; i + j < size; i++) {
      printf("buf[%lu] = %d\n", i, buf[i]);
    }
    i = x;
  }
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);

  unsigned int b   = bytes[16];

  int ns[5];
  ns[0] = 10;
  ns[1] = 11;
  ns[2] = 12;

  printf("b[0x10] = %d, b[0x11] = %d", bytes[16], bytes[17]);

  func(b, bytes[17] + 9, ns);

  free(bytes);
  return 0;
}

/* Nested loops with an inner sink. The inner loop varies deterministically
 * based on the outer loop, so we should end up with one sink, which is in terms
 * of the inner loop, which is in terms of the outer loop. Both the inner and
 * outer loop's max iteration number should be present */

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

