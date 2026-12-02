#include <stdio.h>
#include <stdlib.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");

  /* fscanf reads '1','2' then '3','4' from file offsets 0-3. */
  int a = 0, b = 0;
  int count = fscanf(fp, "%2d%2d", &a, &b);
  fclose(fp);

  /* count == 2: branch NOT TAKEN. */
  if (count != 2) {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  return 0;
}

/* Tests that the fscanf return-value model is symbolic so that a branch on
 * count != N can be solved/flipped by the mutator.
 *
 * Input file digits.bin contains "12345678".
 * fscanf(fp, "%2d%2d", &a, &b) reads two width-limited integers:
 *   '1'=0x31, '2'=0x32 at file offsets 0,1 -> a = 12
 *   '3'=0x33, '4'=0x34 at file offsets 2,3 -> b = 34
 * Returns count = 2.
 *
 * FSCANF message: stream_id=fp, file_offset=0, n_items=2.
 *   ScanfIntSeg[0]: src_offset=0, len=2, fmt_char='d', write_size=4
 *   ScanfIntSeg[1]: src_offset=2, len=2, fmt_char='d', write_size=4
 *
 * Return-value model (symbolic):
 *   FirstByte of seg[0]: FilePos = 0+0+0 = 0 -> B0 = '1' = 0x31
 *   FirstByte of seg[1]: FilePos = 0+2+0 = 2 -> B2 = '3' = 0x33
 *   isdigit(b) = ite(zext(b,W) - '0' <=u 9, 1, 0)
 *   ret = isdigit(B0) + isdigit(B2) = 1 + 1 = 2
 *
 * Branch count != 2: evaluates to FALSE -> NOT TAKEN.
 * To flip (TAKEN): solver sets B0 or B2 to a non-digit byte. */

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
