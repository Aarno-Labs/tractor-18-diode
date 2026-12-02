#include <stdio.h>
#include <string.h>

#define BUFFER_SIZE 25

char global_buf[100];
char fbuf[BUFFER_SIZE];

__attribute__((noinline)) void use(char *buf) {
  printf("accessing buf: %c\n", buf[0]);
}

__attribute__((noinline)) void func(char *head) {
  if (!memcmp(head, "\xff\xd8\xff\xe1", 4) &&
      !memcmp(head + 6, "Exif", 4)) {
    memcpy(global_buf, head, 10);
  } else {
    memset(global_buf, 0, 10);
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

/* Test case inspired by LibRaw's JPEG/EXIF detection:
 *   if (!memcmp(head, "\xff\xd8\xff\xe1", 4) && !memcmp(head + 6, "Exif", 4))
 * The first memcmp checks for the JPEG SOI marker (\xff\xd8) and APP1
 * marker (\xff\xe1) at the start of the buffer. The second checks for the
 * "Exif" identifier at offset 6 (skipping the 2-byte APP1 length field).
 * The input satisfies both conditions, so the "equal" branch is taken.
 */

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/jpeg_exif_full.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

