#include <stdio.h>
#include <stdlib.h>

#define BUF_SIZE 6
#define NEEDS_ESCAPE(c) ((c) == '\\')

static unsigned char *read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");
  unsigned char *buf = malloc(5);
  fread(buf, 1, 5, f);
  fclose(f);
  return buf;
}

/* BUG: the 2-byte escape write happens before the bounds check.
 * When idx == BUF_SIZE - 1 at the start of an escape iteration,
 * buf[BUF_SIZE] is written before the check can fire. */
int __attribute__((noinline)) encode(const unsigned char *input, int len,
                                     char *buf) {
  int idx = 0;
  for (int i = 0; i < len; i++) {
    unsigned char c = input[i];
    if (NEEDS_ESCAPE(c)) {
      buf[idx++] = '\\';
      buf[idx++] = c;  /* <-- overflows when idx was BUF_SIZE - 1 on entry */
    } else {
      buf[idx++] = c;
    }
    if (idx >= BUF_SIZE) {
      return -1;  /* fires too late: escape write already happened */
    }
  }
  return idx;
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);
  char buf[BUF_SIZE] = {0};
  int result = encode(bytes, 5, buf);
  printf("result = %d\n", result);
  free(bytes);
  return 0;
}

/* Tests that idx — the running write offset into buf — is correctly modeled
 * as a symbolic expression over the input bytes, so the solver can identify
 * inputs that overflow buf.
 *
 * Concrete run: input = {0x61, 0x5C, 0x62, 0x62, 0x62} = "a\bbb"
 *   i=0 'a': idx 0->1           (non-escape)
 *   i=1 '\\': idx 1->3          (escape: 2 bytes written)
 *   i=2 'b': idx 3->4           (non-escape)
 *   i=3 'b': idx 4->5           (non-escape)
 *   i=4 'b': idx 5->6, check fires, return -1
 *   No overflow. The escape branch and the bounds check are both exercised.
 *
 * Overflow input: {0x61, 0x5C, 0x62, 0x62, 0x5C} = "a\bb\"
 *   i=0..3 identical to above: idx reaches 5 before i=4.
 *   i=4 '\\' (escape): buf[5]='\\' (ok), buf[6]='\\' (OVERFLOW), idx->7.
 *   Check fires at idx=7 >= 6, but the out-of-bounds write already occurred.
 *   The only difference from the safe input is the value of the last byte. */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/inloop_input.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches -index
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
