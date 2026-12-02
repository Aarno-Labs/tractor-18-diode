#include <stdbool.h>
#include <stdio.h>
#include <string.h>

char fbuf[4];
unsigned long sink;

static inline __attribute__((always_inline)) bool is_ab(const char *s) {
  if (s) {
    return s[0] == 'a' || s[1] == 'b';
  }
  return false;
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");
  fread(fbuf, 1, 2, f);
  fclose(f);

  sink += is_ab(fbuf);
  if (sink) {
    printf("ab\n");
  }

  return 0;
}

/* An always-inline bool function at -O0: the i1 phi of its short-circuit
 * is stored straight into the inlined return slot and reloaded as an i1,
 * which the caller widens to add to a 64-bit counter and branches on. */

/* Setup */
// RUN: %clang_dfsan -g -O0 -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/hello.txt > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -memtransfer -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -memtransfer -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
