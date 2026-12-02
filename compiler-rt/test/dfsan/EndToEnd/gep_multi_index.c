#include <stdio.h>
#include <stdlib.h>

struct RT {
  char A;
  int B[64][64];
  char C;
};

struct ST {
  int X;
  double Y;
  struct RT Z;
};

__attribute__((noinline)) int* CRAZY(long i, long j, long k, struct ST *s) {
    return &s[i].Z.B[j][k];
}

int main(int argc, const char *argv[])
{
  FILE *f = fopen(argv[1], "rb");

  unsigned char buf[25];
  const int read1 = fread(buf, sizeof(unsigned char),
                          25, f);

  unsigned char *b = buf + 16;

  unsigned int width = ((unsigned int)(*b) << 24) +
                        ((unsigned int)(*(b + 1)) << 16) +
                        ((unsigned int)(*(b + 2)) << 8) +
                        (unsigned int)(*(b + 3));

  b += 4;

  unsigned int height = ((unsigned int)(*b) << 24) +
                        ((unsigned int)(*(b + 1)) << 16) +
                        ((unsigned int)(*(b + 2)) << 8) +
                        (unsigned int)(*(b + 3));

  b += 4;
  char bpp = *b;

  struct ST *tea = malloc(width * sizeof(struct ST));
  volatile int *yay = CRAZY(width - 1, height, bpp, tea);

  *yay = 10;

  printf("%d\n", *yay);

  fclose(f);

  return 0;
}

/* A test program which does a crazy GEP. Currently it doesn't generate any sinks
 * but it allows us to test our GEP handling */
/* Setup. We need -O1 to preserve the crazy GEP */
// RUN: %clang_dfsan -g -O1 -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/cwebp-0.6.0.png.SEEDFILE.png > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

