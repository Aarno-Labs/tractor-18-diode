#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

void not_called() {
  printf("Calling shell\n");
  system("/bin/bash");
}

unsigned char* read_bytes(const char *fn)
{
  FILE *f = fopen(fn, "rb");

  unsigned char* buf = malloc(256);
  const int read1 = fread(buf, 1, 256, f);

  fclose(f);

  return buf;
}

int use_them(unsigned char *buf, uint32_t sz) {
  int sum = 0;
  for (uint32_t i = 0; i < sz; ++i) {
    printf("got %c\n", buf[i]);
    sum += (int) buf[i];
  }

  return sum;
}

int checked_function(unsigned char* text1, uint32_t sz1, unsigned char *text2, uint32_t sz2) {
  unsigned char lil_buf[30];

  memcpy(lil_buf, text1, sz1);
  memcpy(lil_buf + sz1, text2, sz2);

  return use_them(lil_buf, 30);
}

int main(int argc, char** argv) {
  unsigned char *bytes = read_bytes(argv[1]);
  uint32_t sz = (uint32_t)bytes[0];
  unsigned char *content = bytes + 1;

  for (uint32_t i = 0; i < sz; ++i) {
    content[i] += (sz * 2);
  }
  printf("sz = %d\n", sz);
  printf("%d\n", checked_function(content, sz, content, sz));
  return 0;
}

/* A test program for data sinks associated with memory transfers. We test
 * that the sinks are logged properly, and check that each byte has the
 * correct expression.
 * In this case that expression should be the byte value plus the first byte
 * in the file times two.
 */

// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/memtransfer_input.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -data -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -data -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

