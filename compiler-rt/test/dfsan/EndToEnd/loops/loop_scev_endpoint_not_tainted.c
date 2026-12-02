#include <stdio.h>
#include <stdlib.h>

unsigned char* read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");

  unsigned char* buf = malloc(25);
  const int read1 = fread(buf, 1, 25, f);

  fclose(f);

  return buf;
}

void __attribute__((noinline)) func(int offset1, int offset2, int *buf) {
  for (int i = 0; i < 20; i++) {
    int idx = i + offset1;
    idx = idx * offset2;
    printf("buf[%d] = %d\n", idx, buf[idx]);
  }
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);

  int ns[40];
  ns[0] = 10;
  ns[1] = 11;
  ns[2] = 12;

  func(bytes[16], 2, ns);

  free(bytes);
  return 0;
}

/* Makes sure we still get the correct expression when the last llvm value
 * before the sink uses a nontainted operand (offset2) */

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/cwebp-0.6.0.png.SEEDFILE.png > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

