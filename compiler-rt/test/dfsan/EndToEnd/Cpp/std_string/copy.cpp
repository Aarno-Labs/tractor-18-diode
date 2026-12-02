#include <cstdio>
#include <cstring>
#include <string>

char global_buf[100];

__attribute__((noinline)) void use_copy(std::string &s) {
  volatile char c = s[3];
  printf("s[3] = %c\n", c);
}

__attribute__((noinline)) void func(const char *raw, size_t len) {
  std::string original(raw, len);

  // Copy construction
  std::string copied(original);
  use_copy(copied);

  // Assignment
  std::string assigned;
  assigned = original;
  use_copy(assigned);

  // Index into the copy to produce a data sink
  char idx = copied[0];
  global_buf[(unsigned char)idx] = 1;
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");
  char buf[64];
  memset(buf, 0, sizeof(buf));
  size_t n = fread(buf, 1, 37, f);
  fclose(f);

  func(buf, n);

  return 0;
}

// Test that taint propagates through std::string copy construction
// and assignment.
//
// Copying a string allocates a new internal buffer (operator new) and
// memcpy's the contents. Both the source and destination must be
// tracked for taint to survive the copy.

/* Setup */
// RUN: %clangxx_dfsan -g %opt -std=c++20 -mllvm -dfsan-rename-instrumented-fns=0 -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/cookies.dat > /dev/null

/* Verify expected IR */
// RUN: %clangxx_dfsan -g %opt -std=c++20 -mllvm -dfsan-rename-instrumented-fns=0 -S -emit-llvm %s -o - | FileCheck %s

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

// CHECK-LABEL: define {{.*}} @_Z4funcPKcm
// CHECK:       {{call|invoke}} {{.*}} @_Znwm
// CHECK:       {{call|invoke}} {{.*}} @_Znwm
//
// _M_assign must be defined locally (not resolved from libstdc++.so) and instrumented by DFSan.
// CHECK-LABEL: define {{.*}} @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_assignERKS4_
// CHECK:       call {{.*}} @dfsan_log_fn_start

