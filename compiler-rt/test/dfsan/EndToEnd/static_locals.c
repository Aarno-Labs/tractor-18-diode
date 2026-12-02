#include <stdio.h>
#include <assert.h>

#define BUF_SIZE 1024

struct st_buf {
  int unused;
  unsigned char buf[BUF_SIZE];
};

struct nested_buf {
  int unused;
  struct st_buf nested;
};

unsigned int add_with_buf(unsigned int width, unsigned int height, FILE *f) {
  unsigned char image[BUF_SIZE];

  if (width * height > BUF_SIZE)
    return -1;

  fread(image, 1, width * height, f);

  unsigned int add = 0;
  unsigned int i;
  for (i = 0; i < height; i++) {
    add += image[i*width];
  }

  return add;
}

unsigned int add_with_st(unsigned int width, unsigned int height, FILE *f) {
  struct st_buf image;

  if (width * height > BUF_SIZE)
    return -1;

  fread(image.buf, 1, width * height, f);

  unsigned int add = 0;
  unsigned int i;
  for (i = 0; i < height; i++) {
    add += image.buf[i*width];
  }

  return add;
}

unsigned int add_with_nested_st(unsigned int width, unsigned int height, FILE *f) {
  struct nested_buf image;

  if (width * height > BUF_SIZE)
    return -1;

  fread(image.nested.buf, 1, width * height, f);

  unsigned int add = 0;
  unsigned int i;
  for (i = 0; i < height; i++) {
    add += image.nested.buf[i*width];
  }

  return add;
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

  rewind(f);
  unsigned int add_buf = add_with_buf(width, height, f);
  rewind(f);
  unsigned int add_st = add_with_st(width, height, f);
  rewind(f);
  unsigned int add_nested = add_with_nested_st(width, height, f);
  fclose(f);

  printf("%u %u %u\n", add_buf, add_st, add_nested);

  assert(add_buf == add_nested && add_buf == add_st);

  return 0;
}

/* A test program for logging function-local static buffers
 *
 * We test:
 * - Using a local static array
 * - Using a local struct with a static array in it
 * - Using a local struct with a struct in it which in trun has a static array (nested!)
 *
 * This test only applies to index expressions
 */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/cwebp-0.6.0.png.SEEDFILE.png

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

