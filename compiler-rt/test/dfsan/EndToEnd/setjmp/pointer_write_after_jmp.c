#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>

char global_buf[10] = {0};

void __attribute__ ((noinline)) write_at_offset(uint8_t offset) {
  char *ptr = global_buf + offset;
  printf("Writing at offset %d\n", offset);
  *ptr = 'Z';
}

void __attribute__ ((noinline)) use_them(uint8_t idx) {
  printf("global_buf[%d]: %c\n", idx, global_buf[idx]);
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  uint8_t offset;
  fread(&offset, sizeof(uint8_t), 1, f);
  fclose(f);

  jmp_buf env;

  if (setjmp(env) == 0) {
    printf("About to longjmp\n");
    longjmp(env, 1);
  } else {
    printf("After longjmp\n");
    write_at_offset(offset);
    use_them(offset);
  }

  return 0;
}

/* Test program for a pointer write (which should become an index sink) after
 * performing a setjmp/longjmp */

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

