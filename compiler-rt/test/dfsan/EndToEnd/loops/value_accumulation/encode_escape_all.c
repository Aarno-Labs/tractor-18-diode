#include <stdio.h>
#include <stdlib.h>

#define BUF_SIZE 5
#define NEEDS_ESCAPE(c) ((c) == '\\')

static unsigned char *read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");
  unsigned char *buf = malloc(3);
  fread(buf, 1, 3, f);
  fclose(f);
  return buf;
}

/* BUG: the 2-byte escape write happens before the bounds check. */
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
      return -1;  /* fires too late when all three chars are '\\' */
    }
  }
  return idx;
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);
  char buf[BUF_SIZE] = {0};
  int result = encode(bytes, 3, buf);
  printf("result = %d\n", result);
  free(bytes);
  return 0;
}

/* Tests that the solver requires ALL three input bytes to equal '\\' to
 * produce an overflow.  With BUF_SIZE=5 and a 3-byte input, each escape
 * contributes 2 to idx and each non-escape contributes 1.
 *
 * The overflow condition at iteration i=2 is:
 *   idx_2 == BUF_SIZE - 1 (= 4)  AND  input[2] == '\\'
 * where idx_2 = ite(input[0]=='\\',2,1) + ite(input[1]=='\\',2,1).
 * idx_2 == 4 iff both input[0] and input[1] are '\\'.
 * So overflow iff all three bytes are '\\'.
 *
 * With any non-escape byte, the maximum idx after the loop is 4, which either
 * keeps every write in-bounds or triggers the check at exactly idx=5 before
 * any out-of-bounds write occurs.
 *
 * Concrete run: input = {0x61, 0x5C, 0x5C} = "a\\"
 *   i=0 'a':  idx 0->1           (non-escape)
 *   i=1 '\\': idx 1->3           (escape: 2 bytes written)
 *   i=2 '\\': buf[3]='\\', buf[4]='\\' (both valid), idx->5, check fires.
 *   Return -1. No overflow. Both the escape branch and the check are exercised.
 *
 * Overflow input: {0x5C, 0x5C, 0x5C} = "\\\\"
 *   i=0 '\\': idx 0->2
 *   i=1 '\\': idx 2->4
 *   i=2 '\\': buf[4]='\\' (ok), buf[5]='\\' (OVERFLOW), idx->6.
 *   Check fires at idx=6 >= 5, but the out-of-bounds write already occurred. */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/all_escape_input.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches -index
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
