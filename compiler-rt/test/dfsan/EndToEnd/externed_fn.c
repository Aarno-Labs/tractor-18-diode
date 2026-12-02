#include <stdio.h>

char bytes[25];
int buf[10];

extern void test(int i, int* buf);

int main(int argc, char **argv)
{
  FILE *f = fopen(argv[1], "rb");
  fread(bytes, 1, 25, f);
  fclose(f);

  if (bytes[0]) {
    test(bytes[0], buf);
  }

  return 0;
}

/* A test program to make sure that global buffers declared in one module
 * are accessible in others. Also to make sure that externed functions work
 * right, but that's a side effect. 
 * The important thing here is that we find the sink -- before the change this
 * test was added in, we wouldn't, because we were removing globals from one
 * module from the memory map as soon as another module was loaded
 */

// Hardcode the filenames to avoid confusion

// RUN: %clang_dfsan -g %opt -c -o %T/externed_fn.o %S/externed_fn.c && %clang_dfsan -g %opt -c -o %T/externed_fn_extra.o %S/externed_fn_extra.c && %clang_dfsan -g %opt %T/externed_fn.o %T/externed_fn_extra.o -o %t.exe

// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/eight.dat > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

