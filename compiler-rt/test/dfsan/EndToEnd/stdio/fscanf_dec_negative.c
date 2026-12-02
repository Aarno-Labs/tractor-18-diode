#include <stdio.h>
#include <stdlib.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");

  /* fscanf reads '-','1','2' from file offsets 0, 1, 2. */
  int val = 0;
  fscanf(fp, "%3d", &val);
  fclose(fp);

  /* val = -12: branch NOT TAKEN. */
  if (val != -12) {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  return 0;
}

/* Tests that the fscanf %d model correctly handles a negative value, applying
 * two's-complement negation to the symbolic digit expression.
 *
 * Input file neg_digits.bin contains "-12345678".
 * fscanf(fp, "%3d", &val) reads '-'=0x2D, '1'=0x31, '2'=0x32 from file
 * offsets 0, 1, 2, parsing "-12" -> val = -12.
 *
 * FSCANF message: stream_id=fp, file_offset=0, n_items=1.
 *   ScanfIntSeg: src_offset=1 (past '-'), len=2, is_negative=1, fmt_char='d',
 *     write_size=4, dst_addr=&val.
 *
 * The sign byte '-' at file offset 0 is concrete and not included in the
 * digit model. The digit bytes at file offsets 1 and 2 are symbolic:
 *   B0 = **value_0_0x1_0x1_little (file offset 1) = 0x31 ('1').
 *   B1 = **value_0_0x2_0x2_little (file offset 2) = 0x32 ('2').
 * FilePos[D] = file_offset + src_offset + D = 0 + 1 + D.
 *
 * Parser model (OutWidth=32):
 *   DigitExpr  = (zext(B0,32) - 0x30) * 10 + (zext(B1,32) - 0x30) = 12
 *   OutputExpr = -DigitExpr = -12 = 0xFFFFFFF4  (is_negative=1)
 *
 * Output bytes at &val (little-endian):
 *   val[byte 0] = 0xF4
 *   val[byte 1] = 0xFF
 *   val[byte 2] = 0xFF
 *   val[byte 3] = 0xFF
 *
 * Branch val != -12: depends on B0 and B1; evaluates to FALSE -> NOT TAKEN. */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/neg_digits.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
