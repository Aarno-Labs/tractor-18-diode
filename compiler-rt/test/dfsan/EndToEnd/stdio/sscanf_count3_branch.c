#include <stdio.h>
#include <stdlib.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");
  char input[9] = {0};
  fread(&input[0], 1, 2, fp);  /* file bytes 0,1 → '1','2' (symbolic) */
  input[2] = ':';               /* literal separator (concrete) */
  fread(&input[3], 1, 2, fp);  /* file bytes 2,3 → '3','4' (symbolic) */
  input[5] = ':';               /* literal separator (concrete) */
  fread(&input[6], 1, 2, fp);  /* file bytes 4,5 → '5','6' (symbolic) */
  fclose(fp);
  /* input = "12:34:56" */

  int a, b, c;
  int count = sscanf(input, "%d:%d:%d", &a, &b, &c);

  /* count == 3: branch NOT TAKEN */
  if (count != 3) {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  return 0;
}

/* Tests the sscanf return-value model with three integer items.
 *
 * Input file digits.bin contains "12345678".
 * Three fread calls load:
 *   input[0]='1', input[1]='2'  (file offsets 0,1 — symbolic)
 *   input[3]='3', input[4]='4'  (file offsets 2,3 — symbolic)
 *   input[6]='5', input[7]='6'  (file offsets 4,5 — symbolic)
 * Colons at input[2], input[5] are concrete.  input = "12:34:56".
 *
 * sscanf(input, "%d:%d:%d", &a, &b, &c) parses three integers and returns 3.
 *
 * SSCANF message: n_items=3, n_int_segs=3.
 *   IntSeg[0]: src_offset=0, len=2, fmt_char='d', write_size=4
 *   IntSeg[1]: src_offset=3, len=2, fmt_char='d', write_size=4
 *   IntSeg[2]: src_offset=6, len=2, fmt_char='d', write_size=4
 *
 * Return-value model (symbolic):
 *   Let B0='1', B2='3', B4='5' be the first-digit bytes of each segment.
 *   ret = isdigit(B0) + isdigit(B2) + isdigit(B4)
 *       = ite(B0-'0' <=u 9, 1, 0)
 *       + ite(B2-'0' <=u 9, 1, 0)
 *       + ite(B4-'0' <=u 9, 1, 0)
 *
 * Branch count != 3:
 *   ret != 3
 * Evaluates to (1+1+1) != 3 = false → NOT TAKEN.
 *
 * To flip (TAKEN): solver sets any one of B0, B2, B4 to a non-digit. */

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
