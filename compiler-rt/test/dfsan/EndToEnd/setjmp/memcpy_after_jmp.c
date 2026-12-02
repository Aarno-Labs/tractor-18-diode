#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

char global_buf1[10] = {0};
char global_buf2[20] = {0};

void __attribute__ ((noinline)) use_them(uint8_t idx) {
  printf("global_buf1[%d]: %c\n", idx, global_buf1[idx]);
}

void __attribute__ ((noinline)) func(uint8_t sz) {
  printf("Performing memcpy of sz %d\n", sz);
  memcpy(global_buf1, global_buf2, sz);
}

int main(int argc, char **argv) {

  // To help distinguish the two global buffers
  memset(global_buf2, 0x5A, sizeof(global_buf2));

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
    func(idx);
    use_them(0);
  }

  return 0;
}

/* Test program for a memtransfer sink that occurs after a setjmp/longjmp */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/index.dat > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -memtransfer
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -memtransfer --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

