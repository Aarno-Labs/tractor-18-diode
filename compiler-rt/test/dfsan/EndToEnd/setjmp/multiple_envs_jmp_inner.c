#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

jmp_buf env_a, env_b;
char global_buf[64] = {0};
uint8_t global_input[16] = {0};

void __attribute__ ((noinline)) use_them(uint8_t idx) {
  printf("global_buf[%d]: 0x%02x\n", idx, global_buf[idx]);
}

void __attribute__ ((noinline)) level3_deepest(uint8_t offset) {
  printf("Level 3: About to longjmp to env_a with offset %d\n", offset);
  longjmp(env_a, 1);  // Jump back to the FIRST setjmp
}

void __attribute__ ((noinline)) level2_inner(uint8_t val) {
  printf("Level 2 (inner): Setting up env_b\n");
  if (setjmp(env_b) == 0) {
    printf("Level 2: env_b set, continuing to level 3\n");
    uint8_t modified = val + global_input[2];
    level3_deepest(modified);
  } else {
    printf("Level 2: Returned to env_b (this should not happen in this test)\n");
  }
}

void __attribute__ ((noinline)) level1_outer(uint8_t val) {
  printf("Level 1: val = %d, calling level2\n", val);
  level2_inner(val);
}

void __attribute__ ((noinline)) process_data(uint8_t idx, uint8_t size) {
  printf("Processing: copying %d bytes at index %d\n", size, idx);
  memcpy(global_buf + idx, global_input, size);
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");
  fread(global_input, sizeof(uint8_t), 16, f);
  fclose(f);

  if (setjmp(env_a) == 0) {
    printf("Main: env_a set, starting nested calls\n");
    level1_outer(global_input[0]);
    printf("This should not print\n");
  } else {
    printf("Main: Returned to env_a after longjmp from deep nesting\n");
    uint8_t idx = global_input[1];
    uint8_t size = global_input[3];
    process_data(idx, size);
    use_them(idx);
  }

  return 0;
}

/* Test program for multiple setjmp/longjmp with multiple jmpbuf envs where the
 * setjmps and longjmps are in different levels of nesting.
 * Here, the following order is tested:
 *
 * setjmp(env_a)
 * setjmp(env_b)
 * longjmp(env_a)
 * */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/multiple_envs.dat > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -memtransfer
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -memtransfer --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

