#include <stdio.h>
#include <stdlib.h>

#include <sanitizer/dfsan_interface.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");
  unsigned char buf[64];

  /* Read more bytes than the file contains so the EOF indicator is set. */
  fread(buf, 1, sizeof(buf), fp);
  int eof_val = feof(fp);
  fclose(fp);

  /* feof should return non-zero: stream position (8) >= file_size (8). */
  if (eof_val) {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
  }

  return 0;
}

/* Tests that feof's return value is symbolic.
 * With an 8-byte input, fread(buf, 1, 64) reads all 8 bytes and sets the
 * EOF indicator.  feof then returns non-zero; the branch is TAKEN.
 *
 * Symbolic model for feof: ite(uge(file_offset, file_size), 1, 0)
 * At runtime file_offset = 8, file_size = 8 → evaluates to 1 → branch TAKEN. */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/input.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
