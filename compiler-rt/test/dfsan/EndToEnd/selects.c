#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>

void __attribute__((noinline)) use_image(unsigned char *image) {
  printf("using image %p\n", image);
}

unsigned int __attribute__((noinline)) get_width(unsigned int width) {
  printf("width is %u\n", width);
  return width;
}

unsigned int __attribute__((noinline)) get_height(unsigned int height) {
  printf("height is %u\n", height);
  return height;
}

unsigned char* read_bytes(const char *fn)
{
  FILE *f = fopen(fn, "rb");

  unsigned char* buf = malloc(25);
  const int read1 = fread(buf, 1, 25, f);

  fclose(f);

  return buf;
}

int main(int argc, char **argv)
{
  unsigned char *bytes = read_bytes(argv[1]);

  // Read width and height. To create simpler expressions
  // we only read the last byte of each instead of doing
  // the hole ntohl dance.
  unsigned char *b   = bytes+19;
  unsigned long width = (long)*b;

  b += 4;
  unsigned long height = (long)*b;

  free(bytes);

  printf("width %lu\n", width);
  printf("height %lu\n", height);

  unsigned char *first;

  if (width > height) {
    first = malloc(get_width(width));
  } else {
    first = malloc(get_height(height));
  }
  use_image(first);

  int fd = open("/dev/urandom", O_RDONLY);

  unsigned int size = width > height ? width : height;
  read(fd, first, size);

  use_image(first);
  free(first);
  close(fd);

  return 0;
}

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/cwebp-0.6.0.png.SEEDFILE.png > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -malloc -input -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -malloc -input -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

