#include <ctype.h>
#include <stdio.h>
#include <string.h>

#define BUFFER_SIZE 25

char global_buf[100];
char fbuf[BUFFER_SIZE];
char input_char;

__attribute__((noinline)) void use(char *buf) {
  printf("accessing buf: %s\n", buf);
}

__attribute__((noinline)) void func(char c, char *buf) {
  volatile int sz; // Volatile to force a `branch` in IR
  sz = isspace(c) || isdigit(c);

  if (sz < 1) {
    sz = sz + 2;
  }

  printf("sz: %d\n", sz);

  memcpy(global_buf, buf, sz);
}

int main(int argc, char **argv) {
  // We expect a null byte in input
  memset(fbuf, 1, BUFFER_SIZE);
  FILE *f = fopen(argv[1], "rb");
  fread(&input_char, 1, 1, f);
  fread(fbuf, 1, BUFFER_SIZE, f);
  fclose(f);

  func(input_char, fbuf);

  use(fbuf);

  return 0;
}

/* Test case for an OR of two ctype functions that flows into a branch
 * constraint */

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/A_hello.dat > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -memtransfer -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -memtransfer -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

