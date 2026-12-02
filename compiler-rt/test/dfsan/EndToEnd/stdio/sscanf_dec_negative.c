#include <stdio.h>
#include <stdlib.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");
  /* Prefill with '-' so the sign byte is concrete; read the digit bytes from
   * the file so they carry symbolic taint. */
  char input[8] = "-";
  fread(input + 1, 1, 2, fp);
  fclose(fp);

  /* input = "-12\0..." */
  int val = 0;
  sscanf(input, "%d", &val);

  /* val = -12: branch NOT TAKEN. */
  if (val != -12) {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  return 0;
}

/* Tests that the sscanf %d model correctly handles a negative value, applying
 * two's-complement negation to the symbolic digit expression.
 *
 * Input file digits.bin contains "12345678".
 * input[0] = '-' (concrete, not tainted).
 * fread loads input[1]='1'=0x31, input[2]='2'=0x32 from file offsets 0 and 1.
 * sscanf(input, "%d", &val) parses "-12" -> val = -12.
 *
 * SSCANF message: SscanfIntSeg with src_offset=1 (past '-'), len=2,
 *   is_negative=1, fmt_char='d', write_size=4, dst_addr=&val.
 *
 * Let B0 = file_byte_0 = input[1] = 0x31, B1 = file_byte_1 = input[2] = 0x32
 * (symbolic, 8-bit; found in State.Memory at M->src + 1 and M->src + 2).
 *
 * Parser model (OutWidth=32):
 *   DigitExpr  = (zext(B0,32) - 48) * 10 + (zext(B1,32) - 48)
 *   OutputExpr = -DigitExpr  (two's-complement negation, is_negative=1)
 *
 * For B0='1', B1='2': DigitExpr=12, OutputExpr=-12 = 0xFFFFFFF4.
 * Output bytes at &val (little-endian):
 *   val[byte 0] = OutputExpr[7:0]   = 0xF4
 *   val[byte 1] = OutputExpr[15:8]  = 0xFF
 *   val[byte 2] = OutputExpr[23:16] = 0xFF
 *   val[byte 3] = OutputExpr[31:24] = 0xFF
 *
 * Branch val != -12: depends on all four bytes of val; evaluates to FALSE
 *   for B0='1', B1='2' -> NOT TAKEN.
 *
 * Note: the sign byte '-' at input[0] is concrete and not included in the
 * digit model.  is_negative=1 is a concrete flag that conditions the negation. */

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
