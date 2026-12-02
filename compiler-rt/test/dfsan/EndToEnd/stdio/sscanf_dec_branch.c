#include <stdio.h>
#include <stdlib.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");
  char input[8] = {0};
  fread(input, 1, 2, fp);
  fclose(fp);

  /* input[0]='1', input[1]='2', then null terminator. */
  int val = 0;
  sscanf(input, "%d", &val);

  /* val = 12: branch NOT TAKEN. */
  if (val != 12) {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  return 0;
}

/* Tests that the sscanf %d model correctly tracks symbolic dependencies from
 * two digit bytes in the input string to the parsed integer output.
 *
 * Input file digits.bin contains ASCII digit characters "12345678".
 * fread loads input[0]='1'=0x31, input[1]='2'=0x32 from file offsets 0 and 1.
 * sscanf(input, "%d", &val) parses "12" -> val = 12.
 *
 * SSCANF message: SscanfIntSeg with src_offset=0, len=2, is_negative=0,
 *   fmt_char='d', write_size=4, dst_addr=&val.
 *
 * Let B0 = file_byte_0 = 0x31, B1 = file_byte_1 = 0x32 (symbolic, 8-bit).
 * Parser model (OutWidth=32):
 *   OutputExpr = (zext(B0,32) - 48) * 10 + (zext(B1,32) - 48)
 *
 * Output bytes stored at &val (little-endian):
 *   val[byte 0] = OutputExpr[7:0]   -- depends on B0 and B1; evaluates to 12
 *   val[byte 1] = OutputExpr[15:8]  -- evaluates to 0
 *   val[byte 2] = OutputExpr[23:16] -- evaluates to 0
 *   val[byte 3] = OutputExpr[31:24] -- evaluates to 0
 *
 * Branch val != 12: depends on all four bytes of val (hence on B0 and B1);
 *   evaluates to FALSE for B0='1', B1='2' -> NOT TAKEN. */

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
