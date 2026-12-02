#include <limits.h>
#include <stdio.h>
#include <string.h>

#define BUFFER_SIZE 25

char global_buf[100];
char fbuf[BUFFER_SIZE];

__attribute__((noinline)) void use(char *buf) {
  printf("accessing buf: %c\n", buf[0]);
}

__attribute__((noinline)) void func(char *buf) {
  int cmp = strncmp(buf, "Hello", INT_MAX);

  if (cmp == 0) {
    memcpy(global_buf, buf, 5);
  } else {
    memset(global_buf, 0, 5);
  }
}

int main(int argc, char **argv) {
  memset(fbuf, 0, BUFFER_SIZE);
  FILE *f = fopen(argv[1], "rb");
  fread(fbuf, 1, BUFFER_SIZE, f);
  fclose(f);

  func(fbuf);

  use(global_buf);

  return 0;
}

/* Test that strncmp with a very large n (INT_MAX, used as a "no limit"
 * sentinel by libraries like tinyxml2) does not crash. The shadow-read
 * must be bounded by bytes_read, not n.
 *
 * The input starts with "Hello" and the literal is "Hello", so the
 * comparison matches the first 5 bytes and diverges at byte 5 (space
 * vs null). The symbolic output should be identical to strncmp_branch.
 */

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/hello.txt > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

