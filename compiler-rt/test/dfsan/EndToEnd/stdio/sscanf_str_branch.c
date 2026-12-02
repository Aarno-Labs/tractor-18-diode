#include <stdio.h>
#include <stdlib.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");
  char input[8] = {0};
  fread(input, 1, 3, fp);
  fclose(fp);

  /* input = "ABC\0..." */
  char dest[8] = {0};
  sscanf(input, "%s", dest);

  /* dest[0] = input[0] = 'A': branch NOT TAKEN. */
  if (dest[0] != 'A') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  /* dest[1] = input[1] = 'B': branch NOT TAKEN. */
  if (dest[1] != 'B') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 2;
  }

  return 0;
}

/* Tests that sscanf propagates %s source bytes symbolically into dest via
 * copyMemory.
 *
 * Input file input.bin contains "ABCDEFGH".
 * fread loads input[0]='A', input[1]='B', input[2]='C' from file offsets 0-2.
 * sscanf(input, "%s", dest) copies the non-whitespace string "ABC" to dest:
 *   dest[0] = input[0] = file_byte_0 = 'A' = 0x41
 *   dest[1] = input[1] = file_byte_1 = 'B' = 0x42
 *   dest[2] = input[2] = file_byte_2 = 'C' = 0x43
 *
 * SSCANF message: SscanfStrSeg with src_offset=0, dst_addr=&dest, len=3.
 *
 * sscanf__process calls:
 *   copyMemory(State, M->src + 0, (uptr)dest, 3)
 * which maps each symbolic input byte to the corresponding dest byte:
 *   dest[0] <- file_byte_0 (**value_0_0x0_0x0_little)
 *   dest[1] <- file_byte_1 (**value_0_0x1_0x1_little)
 *   dest[2] <- file_byte_2 (**value_0_0x2_0x2_little)
 *
 * Branch dest[0] != 'A': depends on file_byte_0; evaluates to FALSE -> NOT TAKEN.
 * Branch dest[1] != 'B': depends on file_byte_1; evaluates to FALSE -> NOT TAKEN. */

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
