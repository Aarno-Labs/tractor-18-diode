#include <stdio.h>
#include <stdlib.h>

void __attribute__((noinline)) use_buf(unsigned char *buf) {}

unsigned char * __attribute__((noinline)) alloc_via_calloc(size_t size) {
  return calloc(1, size);
}

int main(int argc, char **argv)
{
  FILE *f = fopen(argv[1], "rb");

  unsigned char hdr[4];
  fread(hdr, 1, 4, f);
  fclose(f);

  /* Build a tainted size from the first four bytes of the file. */
  size_t size = (size_t)hdr[0]
              | ((size_t)hdr[1] << 8)
              | ((size_t)hdr[2] << 16)
              | ((size_t)hdr[3] << 24);
  size &= 0xFFFF; /* clamp to something reasonable */
  if (size == 0) size = 1;

  /* calloc(1, size) — the size argument is at operand index 1 (size_arg_num=1).
   * The existing calloc_partial_taint.c tests a tainted nmemb (arg 0); this
   * test exercises a tainted size (arg 1), exercising calloc__process's use of
   * CallocMsg->size_arg_num. */
  unsigned char *buf = alloc_via_calloc(size);

  use_buf(buf);
  free(buf);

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

