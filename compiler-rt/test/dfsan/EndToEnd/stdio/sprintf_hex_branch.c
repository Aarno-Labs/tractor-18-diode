#include <stdio.h>
#include <stdlib.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");
  unsigned char buf[1] = {0};
  fread(buf, 1, 1, fp);
  fclose(fp);

  char dest[32] = {0};
  sprintf(dest, "%x", (unsigned)buf[0]);

  /* buf[0] = 'A' = 0x41; sprintf produces "41".
   * dest[0] = '4': branch NOT TAKEN. */
  if (dest[0] != '4') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  /* dest[1] = '1': branch NOT TAKEN. */
  if (dest[1] != '1') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 2;
  }

  return 0;
}

/* Tests symbolic modeling of sprintf with a %x format specifier.
 *
 * fread loads buf[0] = 'A' = 0x41 from file offset 0.
 * sprintf(dest, "%x", 0x41) writes "41" (k=2 hex digits):
 *   dest[0] = '4'
 *   dest[1] = '1'
 *
 * X = symbolic 32-bit argument = zext(file_byte_0, 32).
 * Hex digit model (k=2):
 *   dest[0]: ite((X/16)%16 < 10, '0' + (X/16)%16, 'a' + (X/16)%16 - 10)
 *              For X=0x41: (0x41/16)%16 = 4 < 10 -> '4'  -> NOT TAKEN
 *   dest[1]: ite(X%16 < 10, '0' + X%16, 'a' + X%16 - 10)
 *              For X=0x41: 0x41%16 = 1 < 10 -> '1'  -> NOT TAKEN */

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
