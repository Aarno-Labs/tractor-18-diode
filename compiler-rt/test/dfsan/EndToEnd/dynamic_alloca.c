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

  int* ns = (int*)alloca((b + 3) * sizeof(int));
  ns[0] = 10;
  ns[1] = 11;
  ns[2] = 12;

  int i = func(b + 2, b + 3, ns);

  printf("i = %u\n", i);

  free(bytes);
  return 0;
}

// A test to make sure we handle alloca (the c function) correctly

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

