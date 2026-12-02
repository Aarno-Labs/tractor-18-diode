#include <stdio.h>
#include <stdlib.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");

  /* fscanf reads 'A','B' from file offsets 0 and 1. */
  unsigned int val = 0;
  fscanf(fp, "%2x", &val);
  fclose(fp);

  /* val = 0xAB = 171: branch NOT TAKEN. */
  if (val != 0xAB) {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  return 0;
}

/* Tests that the fscanf %x model correctly tracks symbolic dependencies from
 * two hex digit bytes in the input file to the parsed integer output.
 *
 * Input file input.bin contains "ABCDEFGH".
 * fscanf(fp, "%2x", &val) reads 'A'=0x41 and 'B'=0x42 from file offsets 0
 * and 1, parsing "AB" -> val = 0xAB = 171.
 *
 * FSCANF message: stream_id=fp, file_offset=0, n_items=1.
 *   ScanfIntSeg: src_offset=0, len=2, is_negative=0, fmt_char='x',
 *     write_size=4, dst_addr=&val.
 *
 * Let B0 = **value_0_0x0_0x0_little (file offset 0) = 0x41 ('A').
 *     B1 = **value_0_0x1_0x1_little (file offset 1) = 0x42 ('B').
 * FilePos[D] = file_offset + src_offset + D = 0 + 0 + D.
 *
 * Parser nibble model (OutWidth=32):
 *   nibble(b) = ite(zext(b,32) <=u 0x39, zext(b,32) - 0x30,
 *               ite(zext(b,32) <=u 0x46, zext(b,32) - 0x37,
 *                                        zext(b,32) - 0x57))
 *   OutputExpr = nibble(B0) * 16 + nibble(B1)
 *
 * For B0='A'=0x41: 0x41 > 0x39, 0x41 <=u 0x46 -> nibble = 0x41 - 0x37 = 10
 * For B1='B'=0x42: 0x42 > 0x39, 0x42 <=u 0x46 -> nibble = 0x42 - 0x37 = 11
 * OutputExpr = 10 * 16 + 11 = 171 = 0xAB.
 *
 * Output bytes at &val (little-endian):
 *   val[byte 0] = 0xAB
 *   val[byte 1] = 0x00
 *   val[byte 2] = 0x00
 *   val[byte 3] = 0x00
 *
 * Branch val != 0xAB: depends on B0 and B1; evaluates to FALSE -> NOT TAKEN. */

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
