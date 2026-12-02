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
  memset(buf, 'b', 256);
  const int read1 = fread(buf, 1, 256, f);

  fclose(f);

  return buf;
}

int __attribute__ ((noinline)) use_them(unsigned char *buf, uint32_t sz) {
  int num_out = write(1, buf, 256);
  printf("\n");
  return num_out;
}

int __attribute__ ((noinline)) checked_function(unsigned char* text1, uint32_t sz1) {
  unsigned char buf[256];
  memset(buf, 'a', 256);
  if ((sz1+1) > sizeof(buf) || sz1 < 10 || sz1 % 10 == 0) {
    puts("This input will actually cause an overflow, not what we want for testing!");
    puts("Size for input file must be greater than 5");
    return -1;
  }

  memcpy(text1, buf, sz1 % 10);
  memcpy(buf, text1, 256);

  return use_them(buf, sz1);
}

int main(int argc, char** argv) {
  unsigned char *bytes = read_bytes(argv[1]);
  if (!bytes) {
    return 1;
  }
  uint32_t sz = bytes[0];
  unsigned char *content = bytes;
  int num_written = checked_function(content, sz);
  printf("sz = %d\n", sz);
  printf("Num written is: %d\n", num_written);
  free(bytes);
  return 0;
}

/* A test program for over-read sinks.
 * We test that the sink is logged properly and that the taint it generates
 * reaches an output function. We also verify that we do not over-write
 * existing taint with the over-read taint
 */

// RUN: %clang_dfsan -g %opt -o %t.exe %s

/* Check overread and output data symbolic expressions */

// RUN: DFSAN_OPTIONS="trace_filename=%t.pb,should_taint_overreads=true" %t.exe %S/Inputs/overwrite_existing_taint_input.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -overRead -data -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -overRead -data -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

