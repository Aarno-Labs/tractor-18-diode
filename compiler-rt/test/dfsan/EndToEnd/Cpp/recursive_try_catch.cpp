#include <stdexcept>
#include <stdio.h>

using namespace std;

int global_buf[100];

__attribute__((noinline)) const char * func(const char *buf, int i) {
  const char *out = buf + i;
  printf("Out addr is 0x%p\n", out);

  if (i == 0) {
    try {
      return func(buf, 1);
    } catch( const std::invalid_argument& e ) {
      return out;
    }
  }

  if (i == 1) {
    printf("Eli is crashing out - Throwing error!\n");
    throw std::invalid_argument("Eli doesn't like 1 for totally arbitrary reasons");
  }

  return out;
}

__attribute__((noinline)) void init() {
  for(int i = 0; i < 100; i++) {
    global_buf[i] = i;
  }
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  char msg[12]; // "Hello world"
  fread(msg, sizeof(char), 12, f);

  init();

  const char *out = func(msg, 0);
  printf("Result is %s\n", out);

  int idx = (int)(*out);
  printf("idx: %d\n", idx);
  printf("global_buf[idx] : %d\n", global_buf[idx]);
}

/* Test to track taint that flows through a recursive try-catch */

/* Set-up */
// RUN: %clangxx_dfsan -g %opt -mllvm -dfsan-rename-instrumented-fns=0 -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/hello_world.dat > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.json -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.json
