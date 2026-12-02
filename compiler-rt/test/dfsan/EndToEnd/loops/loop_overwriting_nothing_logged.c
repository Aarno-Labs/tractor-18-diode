#include <stdio.h>
#include <stdlib.h>

void __attribute__((noinline)) use_image(unsigned char *image,
                                         int idx1, int idx2) {
  image[idx1] = 0xFF; printf("i = %u", image[idx2]);
}

unsigned char* read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");

  unsigned char* buf = malloc(25);
  const int read1 = fread(buf, 1, 25, f);

  fclose(f);

  return buf;
}

unsigned int __attribute__((noinline)) sum_3(unsigned char *bytes) {
  unsigned char b0 = bytes[0];
  unsigned char b1 = 12;
  unsigned char b2 = bytes[2];
  unsigned int sum = 0;

  for (size_t i = 0; i < 3; i++){
    if(i == 0) {
      sum += b0;
    } else if(i == 1) {
      sum += b1;
    } else if(i == 2) {
      sum += b2;
    }
  }

  return sum;
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);
  unsigned int width = sum_3(bytes);

  free(bytes);

  printf("width %u\n", width);

  unsigned char* i = malloc(width);

  use_image(i, width / 2, 5);
  free(i);
  return 0;
}

/* Check to make sure we correctly track and generate symbolic expressions for
 * values through loops, even when no op or sink is generated in the loop
 * itself. We will compute the size to malloc using a loop. In one iteration of
 * the loop, the expression going into the size is tainted. In the next, it is
 * not. This test fails if the tainted expression shows up twice because it was
 * not correctly cleared from the ops map on the second loop iteration
 */

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/cwebp-0.6.0.png.SEEDFILE.png > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -malloc
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -malloc --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

