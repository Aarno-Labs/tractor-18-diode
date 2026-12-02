#include <cstdio>
#include <cstring>
#include <string>

char global_buf[100];

__attribute__((noinline)) void func(const char *raw, size_t len) {
  std::string cookies(raw, len);

  size_t pos = cookies.find('=');
  volatile size_t result = pos;

  if (pos != std::string::npos) {
    memcpy(global_buf, raw, pos);
  }
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");
  char buf[64];
  memset(buf, 0, sizeof(buf));
  size_t n = fread(buf, 1, 37, f);
  fclose(f);

  func(buf, n);

  printf("global_buf: %s\n", global_buf);

  return 0;
}

// Test that taint flows through std::string::find() into a branch.
//
// find() compiles to memchr on the string's internal heap buffer.
// This requires operator new to be intercepted so the parser knows
// about the buffer.

/* Setup */
// RUN: %clangxx_dfsan -g %opt -std=c++20 -mllvm -dfsan-rename-instrumented-fns=0 -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/cookies.dat > /dev/null

/* Verify expected IR */
// RUN: %clangxx_dfsan -g %opt -std=c++20 -mllvm -dfsan-rename-instrumented-fns=0 -S -emit-llvm %s -o - | FileCheck %s

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -memtransfer -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -memtransfer -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

// CHECK-LABEL: define {{.*}} @_Z4funcPKcm
// CHECK:       call {{.*}} @_Znwm
// CHECK:       call {{.*}} @__dfsw_memchr
// CHECK:       call void @_ZdlPvm

