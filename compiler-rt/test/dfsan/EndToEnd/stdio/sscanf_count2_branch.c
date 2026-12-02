#include <stdio.h>
#include <stdlib.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");
  char input[6] = {0};
  fread(&input[0], 1, 2, fp);  /* file bytes 0,1 → '1','2' (symbolic) */
  input[2] = ':';               /* literal separator (concrete) */
  fread(&input[3], 1, 2, fp);  /* file bytes 2,3 → '3','4' (symbolic) */
  fclose(fp);
  /* input = "12:34" */

  int a, b;
  int count = sscanf(input, "%d:%d", &a, &b);

  /* count == 2: branch NOT TAKEN */
  if (count != 2) {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  return 0;
}

/* Tests that the sscanf return-value model is symbolic so that a branch on
 * count != N can be solved/flipped by the mutator.
 *
 * Input file digits.bin contains "12345678".
 * Two separate fread calls load:
 *   input[0]='1', input[1]='2'  (file offsets 0,1 — symbolic)
 *   input[3]='3', input[4]='4'  (file offsets 2,3 — symbolic)
 * input[2]=':' is concrete.  input = "12:34".
 *
 * sscanf(input, "%d:%d", &a, &b) parses two integers and returns 2.
 *
 * SSCANF message: n_items=2, n_int_segs=2.
 *   IntSeg[0]: src_offset=0, len=2, fmt_char='d', write_size=4
 *   IntSeg[1]: src_offset=3, len=2, fmt_char='d', write_size=4
 *
 * Return-value model (symbolic):
 *   Let B0 = file_byte_0 = '1' (0x31), B2 = file_byte_2 = '3' (0x33).
 *   FirstByte of seg0 → B0 (symbolic); isdigit(B0) = ite(B0-'0' <=u 9, 1, 0)
 *   FirstByte of seg1 → B2 (symbolic); isdigit(B2) = ite(B2-'0' <=u 9, 1, 0)
 *   ret = isdigit(B0) + isdigit(B2)
 *
 * Branch count != 2:
 *   isdigit(B0) + isdigit(B2) != 2
 * Evaluates to (1+1) != 2 = false → NOT TAKEN.
 *
 * To flip (TAKEN): solver sets B0 or B2 to a non-digit (e.g. 'x' = 0x78). */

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
