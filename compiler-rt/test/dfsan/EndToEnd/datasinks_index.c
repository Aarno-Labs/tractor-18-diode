#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

extern void set_them(uint32_t sz1, uint32_t sz2);
extern uint32_t use_them();

unsigned char* read_bytes(const char *fn)
{
  FILE *f = fopen(fn, "rb");

  unsigned char* buf = malloc(256);
  const int read1 = fread(buf, 1, 256, f);

  fclose(f);

  return buf;
}

uint32_t read_size(const char *fn) {
  FILE *f = fopen(fn, "rb");

  uint32_t size;
  fread(&size, sizeof(size), 1, f);
  fclose(f);

  return size;
}

int main(int argc, char** argv) {
  unsigned char *bytes = read_bytes(argv[1]);
  uint32_t sz = read_size(argv[1]);
  unsigned char *content = bytes + 4;

  content[sz] = content[sz * 2];

  set_them(sz, sz + 1);
  uint32_t res = use_them();

  printf("sz: %u char: %c res: %u\n", sz, content[sz], res);
  return 0;
}

/* A test program for data sinks associated with index expressions. We test that the sinks are logged properly, and check
 * that each byte has the correct expression. In this case that expression should be
 * the byte value plus the first byte in the file times two. */

// We hardcode the filenames to avoid confusion
// RUN: %clang_dfsan -g %opt -c -o %T/datasinks_index.o %S/datasinks_index.c && %clang_dfsan -g %opt -c -o %T/datasinks_index_extra.o %S/datasinks_index_extra.c && %clang_dfsan -g %opt %T/datasinks_index.o %T/datasinks_index_extra.o -o %t.exe
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/datasink_index_input.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -data -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -data -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

