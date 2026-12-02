#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>

char global_buf[10] = {0};

void __attribute__ ((noinline)) set_them(int val) {
  global_buf[val] = 'Y';
}

void __attribute__ ((noinline)) use_them(uint8_t idx) {
  printf("global_buf[%d]: %c\n", idx, global_buf[idx]);
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  uint8_t tainted_val;
  fread(&tainted_val, sizeof(uint8_t), 1, f);
  fclose(f);

  jmp_buf env;

  int ret = setjmp(env);
  if (ret == 0) {
    printf("About to longjmp with tainted value\n");
    longjmp(env, tainted_val);
  } else {
    printf("After longjmp, returned: %d\n", ret);
    set_them(ret);
    use_them(ret % 10);
  }

  return 0;
}

/* Test program for a longjmp that takes in a tainted value
 * Taint propagation is unsupported for longjmp values.
 * This test should produce an empty calcs file. */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/index.dat > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index
// RUN: %validate_dict_calcs -r %S/Calcs/empty.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/empty.inlined.master.json -t %t.inlined.json

