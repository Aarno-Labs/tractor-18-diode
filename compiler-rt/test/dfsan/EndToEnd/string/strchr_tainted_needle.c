#include <stdio.h>
#include <string.h>

char fbuf[4];

__attribute__((noinline)) int is_bool_char(char c) {
  volatile int res; // Volatile to force a `branch` in IR

  if (strchr("tTfF", c) != NULL) {
    res = 1;
  } else {
    res = 0;
  }

  return res;
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");
  fread(fbuf, 1, 1, f);
  fclose(f);

  printf("%d\n", is_bool_char(fbuf[0]));

  return 0;
}

/* Test case for strchr over a constant haystack with a tainted needle.
 * The haystack has no taint, so the result depends only on the needle.
 * The input byte ('H') is not in the haystack, so strchr returns NULL and
 * the branch constraint should be that the byte is not one of t, T, f, F.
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
