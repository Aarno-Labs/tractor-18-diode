#include <cctype>
#include <cstdio>
#include <cstring>

#define BUFFER_SIZE 25

char fbuf[BUFFER_SIZE];
char input_char;

__attribute__((noinline)) void use(char *buf) {
  printf("accessing buf[0]: %c\n", buf[0]);
  printf("accessing buf[1]: %c\n", buf[1]);
}

__attribute__((noinline)) void func(char c, char *buf) {
  int idx = std::isdigit(c);
  buf[idx] = 'Y';
}

int main(int argc, char **argv) {
  memset(fbuf, 1, BUFFER_SIZE);
  FILE *f = fopen(argv[1], "rb");
  fread(&input_char, 1, 1, f);
  fread(fbuf, 1, BUFFER_SIZE, f);
  fclose(f);

  func(input_char, fbuf);

  use(fbuf);

  return 0;
}

// Test that taint flows through std::isdigit (from <cctype>) into an index
// sink. Unlike the other ctype predicates, clang inlines isdigit as a builtin
// arithmetic expression ((c - '0') < 10u) before the DFSan pass runs, so the
// __dfsw_isdigit wrapper is never called and no CTYPE message is emitted. The
// instrumentation pass captures the arithmetic directly, producing an
// equivalent constraint.

/* Setup */
// RUN: %clangxx_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/A.dat > /dev/null

/* Verify expected IR: clang inlines isdigit as arithmetic, not a function call */
// RUN: %clangxx_dfsan -g %opt -S -emit-llvm %s -o - | FileCheck %s

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

// CHECK-LABEL: define {{.*}} @_Z4funccPc
// CHECK:       add {{.*}} -48
// CHECK:       icmp ult i32 {{.*}}, 10
// CHECK-NOT:   call {{.*}} @isdigit
// CHECK-NOT:   call {{.*}} @__ctype_b_loc
