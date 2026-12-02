#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>

char global_buf[10] = {0};

void __attribute__ ((noinline)) set_them(uint8_t idx) {
  global_buf[idx] = 'X';
}

void __attribute__ ((noinline)) use_them(uint8_t idx) {
  printf("global_buf[%d]: %c\n", idx, global_buf[idx]);
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  uint8_t idx;
  fread(&idx, sizeof(uint8_t), 1, f);
  fclose(f);

  jmp_buf env;

  if (setjmp(env) == 0) {
    printf("About to longjmp\n");
    longjmp(env, 1);
  } else {
    printf("After longjmp\n");
    set_them(idx);
    use_them(idx);
  }

  return 0;
}

/* Test program for an index sink after performing a setjmp/longjmp */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/index.dat > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

