#include <stdio.h>
#include <string.h>

#define HEAD_SIZE 32

char global_buf[4];
char head[HEAD_SIZE];

__attribute__((noinline)) void use(char *buf) {
  printf("accessing buf: %c\n", buf[0]);
}

__attribute__((noinline)) void func(char *head) {
  char *cp;
  if ((cp = (char *)memmem(head, HEAD_SIZE, "MMMM", 4)) ||
      (cp = (char *)memmem(head, HEAD_SIZE, "IIII", 4))) {
    memcpy(global_buf, cp, 4);
  } else {
    memset(global_buf, 0, 4);
  }
}

int main(int argc, char **argv) {
  memset(head, 0, HEAD_SIZE);
  FILE *f = fopen(argv[1], "rb");
  fread(head, 1, HEAD_SIZE, f);
  fclose(f);

  func(head);

  use(global_buf);

  return 0;
}

/* Test case inspired by LibRaw's byte-order detection:
 *   if ((cp = (char *)memmem(head, 32, "MMMM", 4)) ||
 *       (cp = (char *)memmem(head, 32, "IIII", 4)))
 * "MMMM" is the big-endian (Motorola) marker; "IIII" is little-endian (Intel).
 * The input starts with "MMMM", so the first memmem finds it and the
 * short-circuit OR skips the second call.
 */

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/mmmm_header.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
