#include <stdio.h>
#include <stdlib.h>

unsigned char* read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");

  unsigned char* buf = malloc(25);
  const int read1 = fread(buf, 1, 25, f);

  fclose(f);

  return buf;
}

void __attribute__((noinline)) non_nested(int i, int size, int *buf) {
  int sum = 0;
  while (i < size) {
    i++;
    sum += i;
    printf("%d\n", i);
  }
  sum = sum / 20;
  printf("buf[%d] = %d\n", sum, buf[sum]);
}

void __attribute__((noinline)) nested(int i, int size, int *buf) {
  int sum = 0;
  for (int j = 0; j < size; j++){
    while (i < size) {
      i++;
      sum += i;
      printf("%d\n", i);
    }
    sum = sum / 20;
    printf("buf[%d] = %d\n", sum, buf[sum]);
  }
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);

  int ns[5];
  ns[0] = 10;
  ns[1] = 11;
  ns[2] = 12;

  non_nested(bytes[16], bytes[17] + 2, ns);
  nested(bytes[16], bytes[17] + 2, ns);

  free(bytes);
  return 0;
}

/* A sink which relies on a value calculated by a loop but the sink is outside
 * the loop. Because of LCSSA, should give a normal non-summarized expression
 * until we implement loop sumarization for non-sinks. Testing both when the
 * inner loop is nested and not
 */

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

