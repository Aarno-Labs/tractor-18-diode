#include <stdio.h>
#include <stdlib.h>

void __attribute__((noinline)) use_buf(unsigned char *buf) {}

/* Takes ptr as a parameter so the compiler cannot fold realloc(NULL, size)
 * into malloc(size) — keeping the realloc call instruction intact in the IR,
 * which means size sits at operand index 1 (ptr is operand 0). */
unsigned char * __attribute__((noinline)) alloc_via_realloc(void *ptr, size_t size) {
  return realloc(ptr, size);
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

  /* realloc(NULL, size) is equivalent to malloc(size).
   * The call instruction in the IR is `call realloc(ptr null, i64 %size)`,
   * so the size operand is at index 1 (size_arg_num=1), not 0.
   * This exercises the malloc__process fix that uses MallocMsg->size_arg_num
   * instead of the hardcoded getOperand(0). */
  unsigned char *buf = alloc_via_realloc(NULL, size);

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

