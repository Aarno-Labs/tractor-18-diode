#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");
  char src[4] = {0};
  fread(src, 1, 3, fp);
  fclose(fp);

  char dest[32] = {0};
  sprintf(dest, "XX%s", src);

  /* src[0] = file byte 0 = 'A' (0x41), copied to dest[2].
   * dest[2] != 'A' is NOT taken. */
  if (dest[2] != 'A') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  return 0;
}

/* Tests that sprintf propagates %s source bytes symbolically into dest.
 *
 * fread loads src[0..2] from file offsets 0..2 ('A','B','C').
 * sprintf(dest, "XX%s", src) writes:
 *   dest[0] = 'X'  (concrete prefix byte)
 *   dest[1] = 'X'  (concrete prefix byte)
 *   dest[2] = src[0] = file byte 0 = 'A' (symbolic: **value_0_0x0_0x0_little)
 *   dest[3] = src[1] = file byte 1 = 'B'
 *   dest[4] = src[2] = file byte 2 = 'C'
 *
 * copyMemory in sprintf__process maps src[i] -> dest[2+i], so the three
 * %s-derived bytes in dest are symbolic.  The branch dest[2] != 'A' is
 * NOT taken because file byte 0 is 0x41. */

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
