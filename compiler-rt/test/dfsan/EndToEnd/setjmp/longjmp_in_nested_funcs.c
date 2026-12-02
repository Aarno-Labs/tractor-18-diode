#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

jmp_buf global_env;
char global_buf[64] = {0};
uint8_t global_input[16] = {0};

void __attribute__ ((noinline)) use_them(uint8_t idx) {
  printf("global_buf[%d]: 0x%02x\n", idx, global_buf[idx]);
}

void __attribute__ ((noinline)) level5_deepest(uint8_t offset) {
  printf("Level 5: About to longjmp with offset %d\n", offset);
  longjmp(global_env, 1);
}

void __attribute__ ((noinline)) level4(uint8_t val) {
  printf("Level 4: val = %d\n", val);
  uint8_t modified = val + global_input[3];
  level5_deepest(modified);
}

void __attribute__ ((noinline)) level3(uint8_t val) {
  printf("Level 3: val = %d\n", val);
  uint8_t modified = val * 2;
  level4(modified);
}

void __attribute__ ((noinline)) level2(uint8_t val) {
  printf("Level 2: val = %d\n", val);
  uint8_t modified = val + 5;
  level3(modified);
}

void __attribute__ ((noinline)) level1(uint8_t val) {
  printf("Level 1: val = %d\n", val);
  level2(val);
}

void __attribute__ ((noinline)) process_data(uint8_t idx, uint8_t size) {
  printf("Processing: copying %d bytes at index %d\n", size, idx);
  memcpy(global_buf + idx, global_input, size);
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  fread(global_input, sizeof(uint8_t), 16, f);
  fclose(f);

  if (setjmp(global_env) == 0) {
    printf("Starting nested function calls\n");
    level1(global_input[0]);
    printf("This should not print\n");
  } else {
    printf("After longjmp from deep nesting\n");
    uint8_t idx = global_input[1];
    uint8_t size = global_input[2];
    process_data(idx, size);
    use_them(idx);
  }

  return 0;
}

/* Test program for a longjmp that is several functions deeper than the
 * function that the setjmp of the same jmpbuf was called. */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/longjmp_in_nested_funcs.dat > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -memtransfer
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -memtransfer --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

