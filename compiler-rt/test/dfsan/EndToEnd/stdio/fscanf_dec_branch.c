#include <stdio.h>
#include <stdlib.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");

  /* fscanf reads '1','2' from file offsets 0 and 1. */
  int val = 0;
  fscanf(fp, "%2d", &val);
  fclose(fp);

  /* val = 12: branch NOT TAKEN. */
  if (val != 12) {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  return 0;
}

/* Tests that the fscanf %d model correctly tracks symbolic dependencies from
 * two digit bytes in the input file to the parsed integer output.
 *
 * Input file digits.bin contains "12345678".
 * fscanf(fp, "%2d", &val) reads '1'=0x31 and '2'=0x32 from file offsets 0
 * and 1, parsing "12" -> val = 12.
 *
 * Internally: ftello gives file_offset=0; fread loads temp_buf[0..7];
 * dfsan_taint_input_range taints temp_buf with fread_label at file offsets 0-7;
 * scan_buffer parses "%2d" consuming 2 bytes; fseeko restores stream to 2.
 *
 * FSCANF message: stream_id=fp, file_offset=0, n_items=1.
 *   ScanfIntSeg: src_offset=0, len=2, is_negative=0, fmt_char='d',
 *     write_size=4, dst_addr=&val.
 *
 * Let B0 = **value_0_0x0_0x0_little (file offset 0) = 0x31 ('1').
 *     B1 = **value_0_0x1_0x1_little (file offset 1) = 0x32 ('2').
 * FilePos[D] = file_offset + src_offset + D = 0 + 0 + D.
 *
 * Parser model (OutWidth=32):
 *   OutputExpr = (zext(B0,32) - 0x30) * 10 + (zext(B1,32) - 0x30)
 *              = (0x31 - 0x30) * 10 + (0x32 - 0x30)
 *              = 1 * 10 + 2 = 12
 *
 * Output bytes stored at &val (little-endian):
 *   val[byte 0] = OutputExpr[7:0]   = 0x0C  (12)
 *   val[byte 1] = OutputExpr[15:8]  = 0x00
 *   val[byte 2] = OutputExpr[23:16] = 0x00
 *   val[byte 3] = OutputExpr[31:24] = 0x00
 *
 * Branch val != 12: depends on B0 and B1; evaluates to FALSE -> NOT TAKEN. */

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
