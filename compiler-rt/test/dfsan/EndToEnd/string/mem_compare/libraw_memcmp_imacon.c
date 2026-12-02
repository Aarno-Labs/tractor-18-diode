#include <stdio.h>
#include <string.h>

#define BUFFER_SIZE 25
#define CMP_LEN 6

char global_buf[100];
char fbuf[BUFFER_SIZE];

__attribute__((noinline)) void use(char *buf) {
  printf("accessing buf: %c\n", buf[0]);
}

__attribute__((noinline)) void func(char *head) {
  if (!memcmp(head, "\0\001\0\001\0@", CMP_LEN)) {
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

/* Test case inspired by LibRaw's Imacon/Leaf Hasselblad raw format detection:
 *   if (!memcmp(head, "\0\001\0\001\0@", 6))
 * The magic marker is a 6-byte binary sequence (00 01 00 01 00 40) at the
 * start of the file. Because the marker contains null bytes it cannot be
 * treated as a C string; the explicit length argument to memcmp is essential.
 * The input starts with these bytes, so the "equal" branch is taken.
 */

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/imacon_raw.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

