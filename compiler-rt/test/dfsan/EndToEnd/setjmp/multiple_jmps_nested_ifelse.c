#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

char global_target[8] = {0};

void __attribute__ ((noinline)) copy_data(uint8_t *src, uint8_t offset, uint8_t size) {
  printf("Copying %d bytes to offset %d\n", size, offset);
  memcpy(global_target + offset, src, size);
}

void __attribute__ ((noinline)) use_them(uint8_t idx) {
  printf("global_target[%d]: 0x%02x\n", idx, global_target[idx]);
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  uint8_t input1[4];
  uint8_t input2[4];
  fread(input1, sizeof(uint8_t), 4, f);
  fread(input2, sizeof(uint8_t), 4, f);
  fclose(f);

  jmp_buf env1, env2;

  int state = setjmp(env1);
  if (state == 0) {
    printf("At first setjmp\n");
    if (setjmp(env2) == 0) {
      printf("About to longjmp to env2\n");
      longjmp(env2, 1);
    } else {
      printf("After longjmp to env2\n");
      copy_data(input2, 0, input2[0]);
      use_them(0);
      printf("About to longjmp to env1\n");
      longjmp(env1, 1);
    }
  } else {
    printf("After longjmp to env1\n");
    copy_data(input1, 4, input1[0]);
    use_them(4);
  }

  return 0;
}

/* Test program for multiple setjmp/longjmp with multiple jmpbuf envs where the
 * setjmps and longjmps are in nested if-else statements. */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/nested_ifelse.dat > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -memtransfer
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -memtransfer --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

