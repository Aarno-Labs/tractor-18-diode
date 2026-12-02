#include <stdio.h>
#include <string.h>

#define BUFFER_SIZE 25
#define CMP_LEN 9

char global_buf[100];
char fbuf[BUFFER_SIZE];

__attribute__((noinline)) void use(char *buf) {
  printf("accessing buf: %c\n", buf[0]);
}

__attribute__((noinline)) void func(char *head) {
  if (!memcmp(head, "DSC-Image", CMP_LEN)) {
    memcpy(global_buf, head, CMP_LEN);
  } else {
    memset(global_buf, 0, CMP_LEN);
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

/* Test case inspired by LibRaw's Rollei raw format detection:
 *   if (!memcmp(head, "DSC-Image", 9))
 * "DSC-Image" is the magic string at the start of Rollei raw files.
 * The input starts with this marker, so the "equal" branch is taken.
 */

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/rollei_raw.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

