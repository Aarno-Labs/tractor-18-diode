#include <stdio.h>
#include <string.h>

char fbuf[4];

__attribute__((noinline)) int index_of_h(char c) {
  volatile int res; // Volatile to force a `branch` in IR
  const char *hay = "wWhH";
  char *p = strchr(hay, c);

  if (p != NULL) {
    res = p - hay;
    if (res == 3) {
      res = 100;
    }
  } else {
    res = -1;
  }

  return res;
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");
  fread(fbuf, 1, 1, f);
  fclose(f);

  printf("%d\n", index_of_h(fbuf[0]));

  return 0;
}

/* Test case for strchr over a constant haystack with a tainted needle.
 * The input byte ('H') is the last byte of the haystack, so strchr returns a
 * non-NULL pointer. The offset computed from it depends on the needle, and
 * the nested branch on that offset should reduce to the byte being 'H'.
 */

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/hello.txt > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -memtransfer -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -memtransfer -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
