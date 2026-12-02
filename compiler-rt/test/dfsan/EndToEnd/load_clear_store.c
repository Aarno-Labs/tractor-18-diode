#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void __attribute__((noinline)) use_image(unsigned char *image) {
}

unsigned char* read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");

  unsigned char* buf = malloc(25);
  const int read1 = fread(buf, 1, 25, f);

  fclose(f);

  return buf;
}

struct S {
  int Sz;
  long t;
  long t2;
};

void __attribute__((noinline)) clear_most(struct S *s, size_t s_size) {
  int size = s->Sz;
  memset(s, 0, s_size);
  s->Sz = size;
}

unsigned char* __attribute__((noinline)) fn(struct S *s, size_t s_size) {
  clear_most(s, s_size);
  return malloc(s->Sz);
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);

  struct S s;
  s.Sz = bytes[16] + 10;

  free(bytes);

  printf("width %u\n", s.Sz);

  unsigned char* i0 = fn(&s, sizeof(struct S));

  use_image(i0);
  free(i0);
  return 0;
}

/* Test that load - clear - store works
 *
 * When we see a load, followed by a store, we have an "optimization" which
 * copies over the contents of the memory map from the load address to the
 * store address, like a memcpy.
 *
 * However, if the loaded address gets overwritten (e.g. by a memclear)
 * before the store happens, our "optimization" could cause the wrong
 * data to be copied over.
 *
 * This test checks that that doesn't happen
 */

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

