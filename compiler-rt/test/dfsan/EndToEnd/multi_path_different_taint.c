#include <stdio.h>
#include <stdlib.h>

void dump_image(unsigned char *image){
  while(1){
    printf("%d", *image);
    image++;
    if(*image == 0){
      break;
    }
  }
}

void use_image(unsigned char *image){
  image[0] = 0xFF;
  image[10] = 0;

  dump_image(image);
}

unsigned char* read_bytes(const char *fn)
{
  FILE *f = fopen(fn, "rb");

  unsigned char* buf = malloc(25);
  const int read1 = fread(buf, 1, 25, f);

  fclose(f);

  return buf;
}

unsigned long png_get_uint_31(unsigned char *b)
{
  unsigned int i = ((unsigned long)(*b) << 24) +
    ((unsigned long)(*(b + 1)) << 16) +
    ((unsigned long)(*(b + 2)) << 8) +
    (unsigned long)(*(b + 3));
  return i;
}

unsigned char* __attribute__((noinline)) fn(unsigned int a, unsigned int n, unsigned int* b){
  return malloc(a + b[n]);
}

int main(int argc, char **argv)
{
  unsigned int ns[2];
  unsigned char *bytes = read_bytes(argv[1]);

  // Read width with corrent endianess
  unsigned char *b   = bytes+16;
  unsigned int width = png_get_uint_31(b);

  free(bytes);

  printf("width %u\n", width);

  ns[0] = width * 2;
  ns[1] = 40;

  // Should have malloc expr of width + 40
  unsigned char* i0 = fn(width, 1, ns);

  // Should have malloc expr of width * 3
  unsigned char* i1 = fn(width, 0, ns);

  // Should have malloc expr of width + 40
  unsigned char* i2 = fn(width, 1, ns);

  use_image(i0);
  use_image(i1);
  use_image(i2);

  free(i0);
  free(i1);
  free(i2);

  return 0;
}

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/cwebp-0.6.0.png.SEEDFILE.png > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -malloc -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -malloc -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

