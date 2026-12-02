#include <stdio.h>
#include <stdlib.h>

static void sink(void *p, size_t n) {
  volatile unsigned char *q = (unsigned char *)p;
  for (size_t i = 0; i < n; i++) (void)q[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");
  unsigned char buf[64];
  size_t nread = fread(buf, 1, 64, fp);
  fclose(fp);

  if (nread < 64) {
    void *p = malloc(nread);
    sink(p, nread);
    free(p);
  }
  sink(buf, 64);

  return 0;
}

/* Tests that fread's return value (read count) is symbolic.
 * With a short input file, fread(buf, 1, 64, fp) returns fewer than 64 items.
 * The branch on nread and the malloc(nread) both see the tainted count. */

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
