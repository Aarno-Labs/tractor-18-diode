#include <stdio.h>
#include <stdlib.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");
  unsigned char buf[1] = {0};
  fread(buf, 1, 1, fp);
  fclose(fp);

  char dest[32] = {0};
  int val = (int)buf[0];
  sprintf(dest, "%d", val);

  /* val = 65 ('A'), sprintf produces "65".
   * dest[0] = '6': branch NOT TAKEN. */
  if (dest[0] != '6') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  /* dest[1] = '5': branch NOT TAKEN. */
  if (dest[1] != '5') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 2;
  }

  return 0;
}

/* Tests full symbolic modeling of sprintf with a %d format specifier.
 *
 * fread loads buf[0] = 'A' = 65 from file offset 0.
 * val = (int)buf[0] = 65 (non-negative, 2-digit decimal).
 * sprintf(dest, "%d", val) writes "65":
 *   dest[0] = '6'
 *   dest[1] = '5'
 *
 * X = symbolic 32-bit argument = zext(file_byte_0, 32).
 * The digit model (k=2 digits, is_negative=0):
 *   dest[0]: '0' + bvurem(bvudiv(X, 10), 10)  -- tens digit
 *              For X=65: 65/10=6, 6%10=6 -> '6'  -> branch NOT TAKEN
 *   dest[1]: '0' + bvurem(X, 10)               -- units digit
 *              For X=65: 65%10=5              -> '5'  -> branch NOT TAKEN */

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
