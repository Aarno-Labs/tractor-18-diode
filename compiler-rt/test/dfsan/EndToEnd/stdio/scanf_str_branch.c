#include <stdio.h>
#include <stdlib.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

int main(void) {
  /* scanf reads 'A','B','C' from stdin offsets 0, 1, and 2. */
  char dest[8] = {0};
  scanf("%3s", dest);

  /* dest[0] = 'A': branch NOT TAKEN. */
  if (dest[0] != 'A') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 1;
  }

  /* dest[1] = 'B': branch NOT TAKEN. */
  if (dest[1] != 'B') {
    void *p = malloc(1);
    sink((volatile unsigned char *)p, 1);
    free(p);
    return 2;
  }

  return 0;
}

/* Tests that scanf propagates %s source bytes symbolically into dest via
 * per-byte stdin-offset constants.
 *
 * Input (stdin, redirected from input.bin) contains "ABCDEFGH".
 * scanf("%3s", dest) reads 'A'=0x41, 'B'=0x42, 'C'=0x43 from stdin offsets
 * 0, 1, 2 and writes them to dest[0..2].
 *
 * Internally: ftello(stdin) gives file_offset=0; fread loads temp_buf[0..7];
 * scan_buffer parses "%3s" consuming 3 bytes.
 *
 * SCANF message: file_offset=0, n_items=1.
 *   ScanfStrSeg: src_offset=0, dst_addr=&dest, len=3.
 *
 * scanf__process creates symbolic bytes from stdin file positions directly
 * (temp_buf was ephemeral; State.Memory has no entries for it):
 *   FilePos[J] = file_offset + src_offset + J = 0 + 0 + J.
 *   dest[0] <- **value_0_0x0_0x0_little = 'A' = 0x41
 *   dest[1] <- **value_0_0x1_0x1_little = 'B' = 0x42
 *   dest[2] <- **value_0_0x2_0x2_little = 'C' = 0x43
 *
 * Branch dest[0] != 'A': depends on stdin offset 0; evaluates to FALSE -> NOT TAKEN.
 * Branch dest[1] != 'B': depends on stdin offset 1; evaluates to FALSE -> NOT TAKEN. */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe < %S/Inputs/input.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
