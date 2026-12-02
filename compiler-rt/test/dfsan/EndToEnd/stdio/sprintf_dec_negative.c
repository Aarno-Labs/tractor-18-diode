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
  int val = (int)buf[0] - 200;
  sprintf(dest, "%d", val);

  /* val = 65 - 200 = -135, sprintf produces "-135".
   * dest[0] = '-': branch NOT TAKEN. */
  if (dest[0] != '-') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  /* dest[1] = '1' (hundreds digit): branch NOT TAKEN. */
  if (dest[1] != '1') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 2;
  }

  return 0;
}

/* Tests symbolic modeling of sprintf with a negative %d value, including
 * the sign byte.
 *
 * fread loads buf[0] = 'A' = 65 from file offset 0.
 * val = (int)buf[0] - 200 = -135 (negative, 3 digit digits plus sign).
 * sprintf(dest, "%d", val) writes "-135":
 *   dest[0] = '-'
 *   dest[1] = '1'
 *   dest[2] = '3'
 *   dest[3] = '5'
 *
 * X = symbolic 32-bit argument = zext(file_byte_0, 32) - 200.
 * is_negative=1 so the segment covers dest[1..3] (digit bytes only).
 * The sign-byte model at dest[0]:
 *   ite(bvslt(X, 0), '-', '0' + bvurem(bvudiv(bvneg(X), 100), 10))
 *   For X=-135: bvslt(-135, 0) is true -> '-'  -> branch NOT TAKEN
 *
 * Digit model (k=3 digits, |X| = 135):
 *   dest[1]: '0' + bvurem(bvudiv(bvneg(X), 100), 10)  -- hundreds
 *              For |X|=135: 135/100=1, 1%10=1 -> '1'  -> branch NOT TAKEN
 *   dest[2]: '0' + bvurem(bvudiv(bvneg(X),  10), 10)  -- tens
 *              For |X|=135: 135/10=13, 13%10=3 -> '3'
 *   dest[3]: '0' + bvurem(bvneg(X), 10)               -- units
 *              For |X|=135: 135%10=5 -> '5'
 *
 * Note: the sign-byte model is conditioned on the concrete digit count k=3
 * observed at runtime.  A mutation that flips the sign of X would change
 * the output length ("-135" vs "135"), which this fixed-width model cannot
 * represent; the mutator must account for that length shift. */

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
