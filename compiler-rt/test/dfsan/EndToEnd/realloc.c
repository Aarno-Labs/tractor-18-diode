#include <stdio.h>
#include <stdlib.h>

unsigned char* read_bytes(const char *fn)
{
  FILE *f = fopen(fn, "rb");

  unsigned char* buf = malloc(25);
  const int read1 = fread(buf, 1, 25, f);

  fclose(f);
  return buf;
}

int __attribute__((noinline)) func(int a, int size, int *buf){
  if (a >= size){
    return -1;
  }

  return buf[a];
}

int main(int argc, char **argv)
{
  unsigned char *bytes = read_bytes(argv[1]);

  unsigned int b = bytes[0];
  free(bytes);

  int* ns = (int*)malloc((b + 3) * sizeof(int));
  ns[0] = 10;
  ns[1] = 11;
  ns[2] = 12;

  int i = func(b + 2, 3, ns);
  printf("i = %u\n", i);

  ns = realloc(ns, 100000);

  i = func(b + 2, 3, ns);
  printf("i = %u\n", i);

  ns = realloc(ns, b + 5 * sizeof(int));
  ns[3] = 13;
  ns[4] = 14;
  ns[5] = 15;

  i = func(b + 4, 5, ns);
  printf("i = %u\n", i);
  free(ns);
  return 0;
}

/* A test program to test realloc functionality.
 * We allocate a small buffer, taint it, and then realloc it much larger,
 * hopefully large enough to force an actual reallocation
 *
 * We then make sure that the expressions/taint are copied over correctly
 *
 * We then realloc it again to a different tainted size, and access it
 * again, outside of its original size. This makes sure that our buffer size
 * expressions are changing correctly
 */

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/zeros.dat > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

