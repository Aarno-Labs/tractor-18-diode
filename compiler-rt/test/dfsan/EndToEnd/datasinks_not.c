#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

void not_called() {
  printf("Calling shell\n");
  system("/bin/bash");
}

void read_size(const char *fn, uint32_t *out_sz)
{
  FILE *f = fopen(fn, "rb");
  if (!f) {
    perror("fopen");
    exit(1);
  }

  unsigned char buf[1];
  const int read1 = fread(buf, 1, sizeof(buf), f);

  fclose(f);

  *out_sz = (uint32_t)buf[0];
}

int use_them(unsigned char *buf, uint32_t sz) {
  int sum = 0;
  for (uint32_t i = 0; i < sz; ++i) {
    printf("got %c\n", buf[i]);
    sum += (int) buf[i];
  }

  return sum;
}

void __attribute__ ((noinline))
get_data(unsigned char *out_data, unsigned char val, uint32_t sz) {
  memset(out_data, val, sz);
}

int __attribute__ ((noinline))
do_it(unsigned char* text1, uint32_t sz1, unsigned char *text2, uint32_t sz2) {
  unsigned char buf[256];

  memcpy(buf, text1, sz1);
  memcpy(buf + sz1, text2, sz2);

  return use_them(buf, 30);
}

int main(int argc, char** argv) {
  uint32_t sz;

  read_size(argv[1], &sz);

  printf("sz = %d\n", sz);

  unsigned char *data = malloc(sz);

  // Fill the buffer with untainted data. The memtransfer
  // size will be tainted but we shouldn't get any data sinks.
  get_data(data, 'B', sz);

  printf("%d\n", do_it(data, sz, data, sz));
  return 0;
}

/* A test program for datasinks where there are no actual data sinks.
 *
 * To test our fallback paths
 */

// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/memtransfer_input.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -data -branches
// RUN: %validate_dict_calcs -r %S/Calcs/empty.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -data -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/empty.inlined.master.json -t %t.inlined.json

