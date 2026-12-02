#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sanitizer/dfsan_interface.h>


size_t __attribute__((noinline)) get_idx(int j) {
  return j;
}

unsigned char* read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");

  unsigned char* buf = malloc(25);
  const int read1 = fread(buf, 1, 25, f);

  fclose(f);

  return buf;
}

// {((sext i32 %start to i64) + ((4 + %height) * %call2) + %buf),+,1}<%for.body8> -> 1 per outer loop
// Good
void __attribute__((noinline)) func(int start, size_t width, size_t height, char *buf) {
  for (int j = start; j < width; j++) {
    printf("\nj = %u\n", j);
    size_t j_idx = get_idx(j);
    for (int i = start; i < height; i++) {
      size_t idx = i + ((height + 4) * j_idx);
      printf("buf[%lu] = %d\n", idx, buf[idx]);
    }
  }
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);

  char ns[27];
  for(int i = 0; i < 27; i++){
    ns[i] = i;
  }

  func(bytes[16], bytes[17] + 3, bytes[18] + 5, ns);

  free(bytes);
  return 0;
}

/* Nested loops with an internal sink. The sink index is only scevable in terms
 * of the inner loop, so we should end up with <outer loop iterations> sinks,
 * each of which only reference the inner loop */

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

