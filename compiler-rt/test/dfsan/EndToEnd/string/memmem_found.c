#include <stdio.h>
#include <string.h>

#define BUFFER_SIZE 25
#define NEEDLE "World"
#define NEEDLE_LEN 5

char global_buf[100];
char fbuf[BUFFER_SIZE];

__attribute__((noinline)) void use(char *buf) {
  printf("accessing buf: %c\n", buf[0]);
}

__attribute__((noinline)) void func(char *buf) {
  void *ptr = memmem(buf, BUFFER_SIZE, NEEDLE, NEEDLE_LEN);
  volatile int sz;

  if (ptr != NULL) {
    sz = (char *)ptr - buf;
  } else {
    sz = BUFFER_SIZE;
  }

  printf("sz: %d\n", sz);

  memcpy(global_buf, buf, sz);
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

/* Test case for memmem flowing into a branch constraint.
 * The needle "World" is present in the input, so memmem returns a non-NULL
 * pointer; the "found" branch is taken.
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
