#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>

jmp_buf global_env;
char global_buf[64] = {0};

uint8_t __attribute__ ((noinline)) get_idx(FILE *f) {
  uint8_t idx; 
  fread(&idx, sizeof(uint8_t), 1, f);

  return idx;
}

void __attribute__ ((noinline)) use_them(uint8_t idx) {
  printf("global_buf[%d]: 0x%02x\n", idx, global_buf[idx]);
}

void __attribute__ ((noinline)) empty_func() {
  printf("Empty func\n");
}

void __attribute__ ((noinline)) do_jmp() {
  printf("About to longjmp\n");
  longjmp(global_env, 1);
}

void __attribute__ ((noinline)) level2() {
  printf("Level 2\n");
  empty_func();
  do_jmp();
}

void __attribute__ ((noinline)) level1() {
  printf("Level 1\n");
  level2();
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  uint8_t idx = get_idx(f);

  if (setjmp(global_env) == 0) {
    level1();
    printf("This should not print\n");
  } else {
    printf("After longjmp\n");
    global_buf[idx] = 'Z';
    use_them(idx);
  }

  return 0;
}

/* Test program to check that the function stack frame info object is properly
 * saved at setjmp and restored after longjmp. */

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

