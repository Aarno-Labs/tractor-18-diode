#include <cstdio>
#include <cstring>
#include <string>

char global_buf[100];

__attribute__((noinline)) void func(const char *raw, size_t len) {
  std::string result;

  // Append tainted data in pieces to force potential reallocation
  for (size_t i = 0; i < len; i++) {
    result += raw[i];
  }

  // Use a byte from the appended string as an index.
  // NOTE: result.size() is not tainted even though it equals len (which is
  // tainted). The string length is built by concrete +1 increments inside
  // operator+=; the relationship to len is through the loop iteration count
  // (control flow), not data flow. DFSan only tracks data flow.
  if (result.size() > 0) {
    char idx = result[0];
    global_buf[(unsigned char)idx] = 1;
  }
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

// Test that taint survives std::string::append() / operator+=.
//
// append may reallocate the internal buffer (operator new for the
// larger buffer, memcpy of old contents, operator delete of old
// buffer). Taint must survive the reallocation.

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
// CHECK:       {{call|invoke}} {{.*}} @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_mutateEmmPKcm
//
// _M_mutate must be defined locally (not resolved from libstdc++.so) and instrumented by DFSan.
// CHECK-LABEL: define {{.*}} @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_mutateEmmPKcm
// CHECK:       call {{.*}} @dfsan_log_fn_start

