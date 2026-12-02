#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

unsigned char* __attribute__ ((noinline)) read_bytes(const char *fn)
{
  FILE *f = fopen(fn, "rb");
  if (!f) {
    perror("file is foobar");
    return NULL;
  }

  unsigned char* buf = malloc(256);
  const int read1 = fread(buf, 1, 256, f);

  fclose(f);

  return buf;
}

int __attribute__ ((noinline)) use_them(unsigned char *buf, uint32_t sz) {
  ssize_t num_out = 0;
  // write to stdout
  num_out = write(1, buf, sz);
  return num_out;
}

int __attribute__ ((noinline)) checked_function(unsigned char* text1, uint32_t sz1) {
  unsigned char buf[256];

  if (sz1 > sizeof(buf)) {
    puts("This input will actually cause an overflow, not what we want for testing!");
    return -1;
  }

  // Use tainted data on the source pointer and not the size so that we don't
  // get an extra data sink representing data flowing into a potential buffer
  // overflow.
  memcpy(buf, text1 + sz1, 20);

  return use_them(buf, sz1);
}

int main(int argc, char** argv) {
  unsigned char *bytes = read_bytes(argv[1]);
  if (!bytes) {
    return 1;
  }
  uint32_t sz = bytes[0];

  printf("sz = %d\n", sz);

  // We use tainted data for the over read operation to have a test for
  // down the road where we mix up labels
  unsigned char *content = bytes + 1;

  printf("Num written is: %d\n", checked_function(content, sz));

  free(bytes);
  return 0;
}

/* A test program for over-read sinks.
We test that the sink is logged properly and that the taint
it generates reaches an output function */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS="trace_filename=%t.pb,should_taint_overreads=false" %t.exe %S/Inputs/memcpy_overread_input.bin > /dev/null

/* Check memtransfer symbolic expressions */
// RUN: DFSAN_OPTIONS="trace_filename=%t.pb,should_taint_overreads=true" %t.exe %S/Inputs/memcpy_overread_input.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -overRead -branches -data
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -overRead -branches -data --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

/* Test that enabling taint overreads at runtime then not asking for them will
 * cause the parser to complain loudly */
// RUN: DFSAN_OPTIONS="trace_filename=%t.pb,should_taint_overreads=true" %t.exe %S/Inputs/memcpy_overread_input.bin > /dev/null
// RUN: not %dfsan_parse %t.pb -output %t.inlined.json -branches -data

