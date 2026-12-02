#include <stdio.h>
#include <stdlib.h>

#include <sanitizer/dfsan_interface.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");
  char buf[256];

  /* fgets reads the 8-byte file in one shot (no newlines, hits EOF).
   * Returns buf (non-NULL), so !fgets(...) is false → branch NOT TAKEN.
   * Symbolic model: ite(ult(0, file_size), 1, 0) != 0 → file_size > 0. */
  if (!fgets(buf, sizeof(buf), fp)) {
    fclose(fp);
    return 1;
  }
  fclose(fp);

  /* buf[0] should be 'A' (0x41): branch NOT TAKEN.
   * buf[0] at file offset 0 is symbolic: **value_0_0x0_0x0_little. */
  if (buf[0] != 'A') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 2;
  }

  return 0;
}

/* Tests two aspects of the fgets implementation:
 *
 * 1. Return-value model (FGETS log message):
 *    fgets at offset 0 on the 8-byte input returns buf (non-NULL), so
 *    !fgets(...) is false → branch NOT TAKEN.
 *    Symbolic expr: ite(ult(0, file_size), 1, 0); constraint for the
 *    taken path requires file_size == 0, which is unsat for input.bin.
 *
 * 2. Buffer content tainting (INPUT messages via dfsan_taint_input_range):
 *    buf[0] at file offset 0 is symbolic: **value_0_0x0_0x0_little.
 *    Branch buf[0] != 'A' is NOT taken (first byte of input.bin is 0x41). */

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
