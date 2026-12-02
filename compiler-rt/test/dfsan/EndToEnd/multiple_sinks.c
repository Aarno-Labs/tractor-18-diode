#include <stdio.h>
#include <string.h>

void __attribute__ ((noinline)) process_them(const unsigned char *from, unsigned char *to, unsigned int len) {
  memcpy(to, from, len);
}

int main(int argc, const char *argv[])
{
  FILE *f = fopen(argv[1], "rb");
  if (!f) {
    perror("fopen");
    return 1;
  }

  unsigned char buf[25];
  fread(buf, sizeof(unsigned char), 25, f);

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

  unsigned char a_row[128];
  // Paranoia: Make sure we have space to do the reads instead
  // of crashing or misbehaving.
  // We don't use mallocs in this test due to issue #123
  if (width > 128) {
    printf("too wide\n");
    return 1;
  }

  unsigned char image[1024];
  // Paranoia: Make sure we have space to do the reads instead
  // of crashing or misbehaving.
  // We don't use mallocs in this test due to issue #123
  if (width * height > 1024) {
    printf("too big\n");
    return 1;
  }

  unsigned char *curr = image;

  for (unsigned int i = 0; i < height; ++i) {
    fread(a_row, width, 1, f);
    process_them(a_row, curr, width);
    curr += width;
  }

  unsigned int add = 0;
  unsigned int i;
  for (i = 0; i < width; i++) {
    add += image[i*height];
  }

  fclose(f);

  printf("%u\n", add);

  return 0;
}

/* A test program for testing that we can ask for multiple sinks correctly. This one
 * has index and memtransfer sinks. */

// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/cwebp-0.6.0.png.SEEDFILE.png > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index -memtransfer -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index -memtransfer -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

