#include <cstdio>
#include <cstring>
#include <string>

char global_buf[100];

__attribute__((noinline)) void func(const char *raw, size_t len) {
  std::string cookies(raw, len);

  size_t pos = cookies.find('=');
  if (pos == std::string::npos)
    return;

  // Extract the key (everything before '=')
  std::string key = cookies.substr(0, pos);

  // Use a byte from the substring as an index
  char idx = key[0];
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

// Test that taint flows through std::string::substr().
//
// substr() allocates a new string (operator new) and copies a portion
// of the original. The resulting string's bytes must carry taint from
// the corresponding source bytes.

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
// CHECK:       call {{.*}} @__dfsw_memchr
// CHECK:       {{call|invoke}} {{.*}} @_Znwm

