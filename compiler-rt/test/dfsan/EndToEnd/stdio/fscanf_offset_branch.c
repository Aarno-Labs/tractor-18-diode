#include <stdio.h>
#include <stdlib.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");

  /* First fscanf reads '1','2' from file offsets 0 and 1. */
  int a = 0;
  fscanf(fp, "%2d", &a);

  /* Second fscanf reads '3','4' from file offsets 2 and 3. */
  int b = 0;
  fscanf(fp, "%2d", &b);

  fclose(fp);

  /* a = 12: branch NOT TAKEN. */
  if (a != 12) {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  /* b = 34: branch NOT TAKEN. */
  if (b != 34) {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 2;
  }

  return 0;
}

/* Tests that sequential fscanf calls correctly log distinct file_offset values,
 * and that fseeko correctly advances the stream between calls.
 *
 * Input file digits.bin contains "12345678".
 *
 * First fscanf(fp, "%2d", &a):
 *   ftello -> file_offset = 0
 *   fread loads temp_buf[0..7]; scan_buffer parses "12" (2 bytes consumed).
 *   fseeko restores stream to offset 0 + 2 = 2.
 *   FSCANF message: file_offset=0, n_items=1.
 *     ScanfIntSeg: src_offset=0, len=2, fmt_char='d', write_size=4, dst_addr=&a.
 *   FilePos[D] = 0 + 0 + D:
 *     B0 = **value_0_0x0_0x0_little = '1' = 0x31
 *     B1 = **value_0_0x1_0x1_little = '2' = 0x32
 *   OutputExpr_a = (B0-'0')*10 + (B1-'0') = 12
 *
 * Second fscanf(fp, "%2d", &b):
 *   ftello -> file_offset = 2
 *   fread loads temp_buf[0..5] (6 remaining bytes); scan_buffer parses "34".
 *   fseeko restores stream to offset 2 + 2 = 4.
 *   FSCANF message: file_offset=2, n_items=1.
 *     ScanfIntSeg: src_offset=0, len=2, fmt_char='d', write_size=4, dst_addr=&b.
 *   FilePos[D] = 2 + 0 + D:
 *     B2 = **value_0_0x2_0x2_little = '3' = 0x33
 *     B3 = **value_0_0x3_0x3_little = '4' = 0x34
 *   OutputExpr_b = (B2-'0')*10 + (B3-'0') = 34
 *
 * Branch a != 12: depends on B0, B1; evaluates to FALSE -> NOT TAKEN.
 * Branch b != 34: depends on B2, B3; evaluates to FALSE -> NOT TAKEN. */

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
