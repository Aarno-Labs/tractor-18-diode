#include <stdio.h>
#include <stdlib.h>

#define ACTUAL_BUF 5
#define BUF_GUARD  6   /* BUG: 1 larger than ACTUAL_BUF */
#define NEEDS_ESCAPE(c) ((c) == '\\')

static unsigned char *read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");
  unsigned char *buf = malloc(4);
  fread(buf, 1, 4, f);
  fclose(f);
  return buf;
}

/* BUG: BUF_GUARD is larger than the actual buffer allocation.
 * The in-loop check fires at idx >= BUF_GUARD (= 6), but buf has only
 * ACTUAL_BUF (= 5) bytes (valid indices 0-4).  If the loop exits normally
 * with idx == 5 — possible when an escape character inflates idx by 2 —
 * the post-loop terminator write buf[5] overflows. */
int __attribute__((noinline)) encode(const unsigned char *input, int len,
                                     char *buf) {
  int idx = 0;
  for (int i = 0; i < len; i++) {
    unsigned char c = input[i];
    if (NEEDS_ESCAPE(c)) {
      buf[idx++] = '\\';
      buf[idx++] = c;
    } else {
      buf[idx++] = c;
    }
    if (idx >= BUF_GUARD) {
      return -1;
    }
  }
  buf[idx] = '\0';  /* <-- overflows when idx >= ACTUAL_BUF */
  return idx;
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);
  char buf[ACTUAL_BUF] = {0};
  int result = encode(bytes, 4, buf);
  printf("result = %d\n", result);
  free(bytes);
  return 0;
}

/* Tests that the post-loop write index is correctly modeled symbolically,
 * so the solver can find inputs where it exceeds the actual buffer bound.
 *
 * Concrete run: input = {0x61, 0x61, 0x61, 0x61} = "aaaa"
 *   All non-escape: idx 0->1->2->3->4 after the loop.
 *   Post-loop: buf[4] = '\0' — valid (last byte of buf[ACTUAL_BUF]).
 *   Return 4. No overflow; the post-loop write is exercised.
 *
 * Overflow input: {0x61, 0x5C, 0x61, 0x61} = "a\aa"
 *   i=0 'a': idx 0->1
 *   i=1 '\\': idx 1->3          (escape: 2 bytes, writes buf[1] and buf[2])
 *   i=2 'a': idx 3->4
 *   i=3 'a': idx 4->5
 *   Check never fires: 5 < BUF_GUARD (6).
 *   Post-loop: buf[5] = '\0' (OVERFLOW — buf only has indices 0-4).
 *   The in-loop writes stay within bounds; only the post-loop write overflows.
 *   The only difference from the safe input is the value of byte 1. */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/postloop_input.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches -index
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
