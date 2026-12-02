#include <stdio.h>
#include <stdlib.h>

static void sink(void *p, size_t n) {
  volatile unsigned char *q = (unsigned char *)p;
  for (size_t i = 0; i < n; i++) (void)q[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");

  fseek(fp, 0, SEEK_END);
  long file_size = ftell(fp);
  fseek(fp, 0, SEEK_SET);
  fclose(fp);

  if (file_size > 4) {
    void *p = malloc((size_t)file_size);
    sink(p, (size_t)file_size);
    free(p);
  }

  return 0;
}

/* Tests that ftell after fseek(SEEK_END) returns a symbolic file_size.
 * The 8-byte input makes file_size=8; branch file_size > 4 is taken.
 * malloc(file_size) creates an alloc_access sink with symbolic size. */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/input.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches -malloc
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches -malloc --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
