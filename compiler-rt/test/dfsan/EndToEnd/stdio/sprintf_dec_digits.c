#include <stdio.h>
#include <stdlib.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");
  unsigned char buf[2] = {0};
  fread(buf, 1, 2, fp);
  fclose(fp);

  char dest[32] = {0};
  int val = (int)(buf[0] - '0') * 10 + (int)(buf[1] - '0');
  sprintf(dest, "%d", val);

  /* buf[0]='1', buf[1]='2' -> val=12, sprintf produces "12".
   * dest[0] = '1': branch NOT TAKEN. */
  if (dest[0] != '1') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  /* dest[1] = '2': branch NOT TAKEN. */
  if (dest[1] != '2') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 2;
  }

  return 0;
}

/* Tests that the %d digit model correctly tracks symbolic dependencies across
 * two input bytes combined into a single integer value.
 *
 * Input file digits.bin contains ASCII digit characters "12345678".
 * fread loads buf[0]='1'=49, buf[1]='2'=50 from file offsets 0 and 1.
 * val = (buf[0]-'0')*10 + (buf[1]-'0') = 1*10 + 2 = 12.
 * sprintf(dest, "%d", val) writes "12" (k=2 digits, is_negative=0):
 *   dest[0] = '1'
 *   dest[1] = '2'
 *
 * Let B0 = zext(file_byte_0, 32), B1 = zext(file_byte_1, 32).
 * X = (B0 - 48) * 10 + (B1 - 48)  (the 32-bit argument to sprintf).
 * Digit model (k=2):
 *   dest[0]: '0' + bvurem(bvudiv(X, 10), 10)  -- tens digit
 *              Depends on both B0 and B1; evaluates to '1' -> NOT TAKEN
 *   dest[1]: '0' + bvurem(X, 10)               -- units digit
 *              Depends on both B0 and B1; evaluates to '2' -> NOT TAKEN
 *
 * This test verifies that the symbolic expression for each output digit
 * correctly captures dependencies on multiple input bytes. */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/digits.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
