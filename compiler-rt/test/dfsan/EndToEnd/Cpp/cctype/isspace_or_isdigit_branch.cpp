#include <cctype>
#include <cstdio>
#include <cstring>

#define BUFFER_SIZE 25

char global_buf[100];
char fbuf[BUFFER_SIZE];
char input_char;

__attribute__((noinline)) void use(char *buf) {
  printf("accessing buf: %s\n", buf);
}

__attribute__((noinline)) void func(char c, char *buf) {
  volatile int sz; // Volatile to force a `branch` in IR
  sz = std::isspace(c) || std::isdigit(c);

  if (sz < 1) {
    sz = sz + 2;
  }

  printf("sz: %d\n", sz);

  memcpy(global_buf, buf, sz);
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

// Test that taint flows through std::isspace || std::isdigit (from <cctype>)
// into a branch constraint. In C++, both functions compile to direct calls
// rather than the __ctype_b_loc macro table lookup.

/* Setup */
// RUN: %clangxx_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/A_hello.dat > /dev/null

/* Verify expected IR: both functions must compile to direct calls, not the
   __ctype_b_loc macro pattern */
// RUN: %clangxx_dfsan -g %opt -S -emit-llvm %s -o - | FileCheck %s

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

// CHECK-LABEL: define {{.*}} @_Z4funccPc
// CHECK:       call {{.*}} @__dfsw_isspace
// isdigit is inlined by clang as arithmetic rather than a function call
// CHECK:       add {{.*}} -48
// CHECK:       icmp ult i32 {{.*}}, 10
// CHECK-NOT:   call {{.*}} @isdigit
// CHECK-NOT:   call {{.*}} @__ctype_b_loc
