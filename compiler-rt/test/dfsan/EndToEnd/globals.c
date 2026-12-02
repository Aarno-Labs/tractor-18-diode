#include <stdio.h>

extern void fill_it_buf(FILE *f, int len);
extern int get_it_buf(int idx);

extern void fill_it_st(FILE *f, int len);
extern int get_it_st(int idx);

extern void fill_it_nested_st(FILE *f, int len);
extern int get_it_nested_st(int idx);

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  unsigned char buf[25];
  fread(buf, sizeof(unsigned char), 26, f);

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

  char c;

  rewind(f);
  fill_it_buf(f, width * height);
  c = get_it_buf(width);
  printf("%c\n", c);

  rewind(f);
  fill_it_st(f, width * height);
  c = get_it_st(width);
  printf("%c\n", c);

  rewind(f);
  fill_it_nested_st(f, width * height);
  c = get_it_nested_st(width);
  printf("%c\n", c);

  fclose(f);
  return 0;
}

/* A test program for logging global static buffers. It consists of two files:
 * - globals.c
 * - globals_extra.c
 * Mostly to prevent any optimizations from getting rid of the global buffers or
 * doing any other "smart" things.
 *
 * We test:
 * - Using a global static array
 * - Using a global struct with a static array in it
 * - Using a global struct with a struct in it which in turn has a static array
 *
 * This test only applies to index expressions.
 */
// We hardcode the filenames to avoid confusion
// RUN: %clang_dfsan -g %opt -c -o %T/globals.o %S/globals.c && %clang_dfsan -g %opt -c -o %T/globals_extra.o %S/globals_extra.c && %clang_dfsan -g %opt %T/globals.o %T/globals_extra.o -o %t.exe
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/cwebp-0.6.0.png.SEEDFILE.png > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

