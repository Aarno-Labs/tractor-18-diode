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

  /* input[0]='A', input[1]='B', then null terminator. */
  unsigned int val = 0;
  sscanf(input, "%x", &val);

  /* val = 0xAB = 171: branch NOT TAKEN. */
  if (val != 0xAB) {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  return 0;
}

/* Tests that the sscanf %x model correctly tracks symbolic dependencies from
 * two hex digit bytes in the input string to the parsed integer output.
 *
 * Input file input.bin contains "ABCDEFGH".
 * fread loads input[0]='A'=0x41, input[1]='B'=0x42 from file offsets 0 and 1.
 * sscanf(input, "%x", &val) parses "AB" -> val = 0xAB = 171.
 *
 * SSCANF message: SscanfIntSeg with src_offset=0, len=2, is_negative=0,
 *   fmt_char='x', write_size=4, dst_addr=&val.
 *
 * Let B0 = file_byte_0 = 0x41, B1 = file_byte_1 = 0x42 (symbolic, 8-bit).
 * Parser nibble model (OutWidth=32):
 *   nibble(b) = ite(zext(b,32) <= 0x39, zext(b,32) - 0x30,
 *               ite(zext(b,32) <= 0x46, zext(b,32) - 0x37,
 *                                       zext(b,32) - 0x57))
 *   OutputExpr = nibble(B0) * 16 + nibble(B1)
 *
 * For B0='A'=0x41: 0x41 > 0x39, 0x41 <= 0x46 -> nibble = 0x41 - 0x37 = 10
 * For B1='B'=0x42: 0x42 > 0x39, 0x42 <= 0x46 -> nibble = 0x42 - 0x37 = 11
 * OutputExpr = 10 * 16 + 11 = 171 = 0xAB.
 *
 * Output bytes at &val (little-endian):
 *   val[byte 0] = OutputExpr[7:0]   = 0xAB
 *   val[byte 1] = OutputExpr[15:8]  = 0x00
 *   val[byte 2] = OutputExpr[23:16] = 0x00
 *   val[byte 3] = OutputExpr[31:24] = 0x00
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
