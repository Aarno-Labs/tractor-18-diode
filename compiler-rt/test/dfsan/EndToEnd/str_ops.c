#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define __NO_STRING_INLINES 1

char gbuf[128];
char fbuf[25];

void __attribute__((noinline)) print_idx(char idx) {
  int n = gbuf[idx];
  printf("\tgbif[%d] =  %d\n", idx, n);
}

int main(int argc, char **argv)
{
  // We want the null byte to be in the read-in file
  // We memset here so things will explode if it's not
  memset(fbuf, 1, 25);
  FILE *f = fopen(argv[1], "rb");
  fread(fbuf, 1, 25, f);
  fclose(f);

  // XXX: With logging support added for strlen, having sz be strlen(fbuf) will
  // add more sinks than expected. We set it to 12 for the time being since
  // that is the expected length in the `hello.txt` input.
  // This is a temporary band-aid. Cleaner would be to separate all str ops
  // being tested here and be able to assert on the contents of the input.
  // size_t sz = strlen(fbuf);
  size_t sz = 12;
  printf("Read string of size %lu\n\n", strlen(fbuf));

  printf("Strcpy:\n");
  char str[25];
  memset(str, 1, 25);
  strcpy(str, fbuf);
  // str[4] and str[sz] should have sinks, while
  // str[sz + 1] should not
  print_idx(str[4]);
  print_idx(str[sz]);
  print_idx(str[sz + 1]);

  printf("Strncpy\n");
  memset(str, 1, 25);
  str[sz + 1] = fbuf[0];
  strncpy(str, fbuf, 16);
  // even though str[sz + 1] = fbuf[0] was done, there
  // shouldn't be a sink on these because strncpy
  // should have cleared them
  print_idx(str[sz]);
  print_idx(str[sz + 1]);

  printf("Strdup\n");
  char *str2 = strdup(fbuf);
  // both str2[4] and str2[sz] should have sinks
  print_idx(str2[4]);
  print_idx(str2[sz]);

  free(str2);
  return 0;
}

/* Test to make sure expressions are propagated through str operations correctly */

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/hello.txt > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

