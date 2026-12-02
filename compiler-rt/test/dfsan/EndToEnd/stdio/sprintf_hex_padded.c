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
  sprintf(dest, "%04x", (unsigned)buf[0]);

  /* buf[0] = 'A' = 0x41; sprintf produces "0041" (zero-padded to 4 digits).
   * dest[0] = '0': branch NOT TAKEN (zero-pad position). */
  if (dest[0] != '0') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  /* dest[1] = '0': branch NOT TAKEN (zero-pad position). */
  if (dest[1] != '0') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 2;
  }

  /* dest[2] = '4': branch NOT TAKEN. */
  if (dest[2] != '4') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 3;
  }

  /* dest[3] = '1': branch NOT TAKEN. */
  if (dest[3] != '1') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 4;
  }

  return 0;
}

/* Tests symbolic modeling of sprintf with a %04x zero-padded format specifier.
 *
 * fread loads buf[0] = 'A' = 0x41 from file offset 0.
 * sprintf(dest, "%04x", 0x41) writes "0041" (k=4 digits, zero-padded):
 *   dest[0] = '0'  (zero-pad, high nybble 0)
 *   dest[1] = '0'  (zero-pad, second nybble 0)
 *   dest[2] = '4'
 *   dest[3] = '1'
 *
 * X = symbolic 32-bit argument = zext(file_byte_0, 32).
 * Hex digit model (k=4):
 *   dest[0]: nybble = (X / 16^3) % 16 = (X / 4096) % 16
 *              For X=0x41: 0x41/4096 = 0 -> '0'  -> NOT TAKEN
 *   dest[1]: nybble = (X / 16^2) % 16 = (X / 256) % 16
 *              For X=0x41: 0x41/256 = 0 -> '0'  -> NOT TAKEN
 *   dest[2]: nybble = (X / 16^1) % 16 = (X / 16) % 16
 *              For X=0x41: 0x41/16 = 4 -> '4'  -> NOT TAKEN
 *   dest[3]: nybble = (X / 16^0) % 16 = X % 16
 *              For X=0x41: 0x41%16 = 1 -> '1'  -> NOT TAKEN
 *
 * Zero-padding is handled naturally by the model: for a k-digit segment,
 * high-order nybbles of a small value evaluate to 0, giving '0' which
 * matches the zero-padded output exactly. */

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
