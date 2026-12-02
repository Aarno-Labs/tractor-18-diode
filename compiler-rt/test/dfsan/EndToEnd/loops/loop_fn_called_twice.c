#include <stdio.h>
#include <stdlib.h>

unsigned char* read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");

  unsigned char* buf = malloc(25);
  const int read1 = fread(buf, 1, 25, f);

  fclose(f);

  return buf;
}

void __attribute__((noinline)) func(int i, int size, int *buf) {
  while (i < size) {
    i++;
    printf("buf[%d] = %d\n", i, buf[i]);
  }
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);

  unsigned int b   = bytes[16];

  int ns[5];
  ns[0] = 10;
  ns[1] = 11;
  ns[2] = 12;

  if (b < 100){
    printf("Running round 1\n");
    func(b, bytes[17] + 9, ns);
    printf("Running round 2\n");
    func(b, bytes[19], ns);
  }

  free(bytes);
  return 0;
}

/* Checking to make sure variables in a loop are cleared for the second call */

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

