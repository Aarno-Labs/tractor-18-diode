#include <stdio.h>
#include <string.h>

#define BUFFER_SIZE 25

char global_buf[100];
char fbuf[BUFFER_SIZE];

__attribute__((noinline)) void set(char *buf, int idx, char e) {
  printf("setting buf[%d] with: %c\n", idx, e);
  buf[idx] = e;
}

__attribute__((noinline)) void func(char *buf) {
  // First strlen creates a StringExpr for the buffer.
  int sz1 = strlen(buf);
  printf("sz1: %d\n", sz1);

  // Second strlen on a concrete offset into the same buffer.
  // The pointer (buf + 4) has no symbolic expression, but its address
  // falls within the existing StringExpr — exercises the code path where
  // str_addr != TargetStr->Addr (i.e. the pointer is mid-string).
  int sz2 = strlen(buf + 4);
  printf("sz2: %d\n", sz2);

  set(global_buf, sz2, 'Z');
}

int main(int argc, char **argv) {
  // We expect a null byte in input
  memset(fbuf, 1, BUFFER_SIZE);
  FILE *f = fopen(argv[1], "rb");
  fread(fbuf, 1, BUFFER_SIZE, f);
  fclose(f);

  func(fbuf);

  return 0;
}

/* Test case for a strlen on a concrete offset into an existing string expr.
 * Regression test for: strindexof__process crashing when str_addr falls
 * within an existing StringExpr but no symbolic expression exists for the
 * pointer (str_addr != TargetStr->Addr). */

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/hello.txt > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
