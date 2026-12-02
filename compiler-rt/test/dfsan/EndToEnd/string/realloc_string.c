#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUFFER_SIZE 16

char fbuf[BUFFER_SIZE];

__attribute__((noinline)) void check(const char *s) {
  volatile int sz; // Volatile to force a `branch` in IR
  sz = strlen(s);

  if (sz > 5) {
    sz = sz + 2;
  }

  printf("sz: %d\n", sz);
}

int main(int argc, char **argv) {
  memset(fbuf, 0, BUFFER_SIZE);
  FILE *f = fopen(argv[1], "rb");
  fread(fbuf, 1, BUFFER_SIZE - 1, f);
  fclose(f);

  char *buf = malloc(BUFFER_SIZE);
  strcpy(buf, fbuf);
  check(buf);
  buf = realloc(buf, 4096);
  check(buf);
  free(buf);

  return 0;
}

/* A tainted string tracked in a heap buffer (the first strlen registers it)
 * that is then realloc()ed: the string moves with the buffer, and the strlen
 * at the new address still constrains the branch. */

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/hello.txt > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -memtransfer -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -memtransfer -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
