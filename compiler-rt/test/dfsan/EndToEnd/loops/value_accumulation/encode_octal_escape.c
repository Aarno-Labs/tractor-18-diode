#include <stdio.h>
#include <stdlib.h>

#define BUF_SIZE    256
#define N_INPUT     200
#define NEEDS_ESCAPE(c) ((c) == '\\')

static unsigned char *read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");
  unsigned char *buf = malloc(N_INPUT);
  fread(buf, 1, N_INPUT, f);
  fclose(f);
  return buf;
}

/* Mirrors the HPDF_StringToBytes loop exactly: non-escape chars write 1 byte;
 * escape chars write 4 bytes (backslash + 3 octal digits).  The bounds check
 * fires AFTER all 4 bytes are written, so if idx is in [BUF_SIZE-3, BUF_SIZE-1]
 * at the start of an escape iteration, 1-3 bytes go out of bounds before the
 * check has a chance to fire. */
int __attribute__((noinline)) encode(const unsigned char *input, int len,
                                     char *buf) {
  int idx = 0;
  for (int i = 0; i < len; i++) {
    unsigned char c = input[i];
    if (NEEDS_ESCAPE(c)) {
      buf[idx++] = '\\';
      buf[idx]    = (char)(c >> 6);        /* high octal digit  */
      buf[idx]   += '0';
      idx++;
      buf[idx]    = (char)((c & 0x38) >> 3); /* mid octal digit   */
      buf[idx]   += '0';
      idx++;
      buf[idx]    = (char)(c & 0x07);      /* low octal digit   */
      buf[idx]   += '0';
      idx++;
    } else {
      buf[idx++] = c;
    }
    if (idx >= BUF_SIZE) {
      return -1;  /* fires too late when idx was already >= BUF_SIZE - 3 */
    }
  }
  return idx;
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);
  char buf[BUF_SIZE] = {0};
  int result = encode(bytes, N_INPUT, buf);
  printf("result = %d\n", result);
  free(bytes);
  return 0;
}

/* Mirrors the HPDF_StringToBytes bug.  Each escape character expands
 * to 4 bytes; the bounds check runs after the full 4-byte write.
 *
 * idx after N_INPUT iterations:
 *   idx = N_INPUT + 3 * (number of escape chars)
 * Overflow condition (idx >= BUF_SIZE - 3 at start of escape iteration):
 *   N_INPUT + 3 * escapes_before_k >= BUF_SIZE - 3
 *   => escapes_before_k >= (BUF_SIZE - 3 - N_INPUT) / 3  =  (253 - 200) / 3 = 18
 * So >= 18 escape characters anywhere in the prefix of the overflowing
 * iteration are sufficient to trigger the bug.
 *
 * Concrete run: input = 200 bytes, 5 escapes at offsets 20,60,100,140,180.
 *   idx = 195 + 5*4 = 215.  Check never fires.  Return 215.
 *   Both the escape branch (taken 5 times) and the non-escape path are
 *   exercised; all 200 escape-branch conditions appear in the trace. */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/octal_escape_input.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches -index
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
