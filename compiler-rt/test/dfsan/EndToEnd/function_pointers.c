#include <stdio.h>
#include <stdlib.h>
#include <assert.h>

#include <sanitizer/dfsan_interface.h>

void __attribute__((noinline)) use_image(char *image){
}

unsigned char* read_bytes(const char *fn)
{
  FILE *f = fopen(fn, "rb");

  unsigned char* buf = malloc(25);
  const int read1 = fread(buf, 1, 25, f);

  fclose(f);

  return buf;
}

unsigned long __attribute__((noinline)) png_get_uint_31(unsigned char *b) {
  unsigned int i = ((unsigned long)(*b) << 24) +
    ((unsigned long)(*(b + 1)) << 16) +
    ((unsigned long)(*(b + 2)) << 8) +
    (unsigned long)(*(b + 3));
  return i;
}

char * __attribute__((noinline)) allocator(unsigned long a){
  return malloc(a);
}

typedef unsigned long (*get_uint31_ty)(unsigned char *);
typedef char * (*allocator_ty)(unsigned long);

get_uint31_ty __attribute__((noinline)) get_get_uint31_ty() {
  return png_get_uint_31;
}

allocator_ty __attribute__((noinline)) get_allocator() {
  return allocator;
}

int main(int argc, char **argv)
{
  unsigned char *bytes = read_bytes(argv[1]);

  unsigned char *b = bytes+16;

  get_uint31_ty g = get_get_uint31_ty();
  unsigned long width = g(b);

  assert(dfsan_get_label(width) != 0 && "Got untainted value from function pointer");

  free(bytes);

  printf("width %lu\n", width);

  // Should have malloc expr of width
  allocator_ty func = get_allocator();
  char* i0 = func(width);

  use_image(i0);

  free(i0);

  return 0;
}

/* This test checks that instrumented function pointers are handled correctly */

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

