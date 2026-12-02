#include <cstdio>
#include <cstring>
#include <string>

__attribute__((noinline)) size_t func(const char *raw, size_t len) {
  // SSO path: len <= 15 keeps _M_p in the SSO buffer (union.anon start).
  // find() calls memchr(_M_p, 'Z', len); 'Z' is not in the input so the
  // not-found branch is taken and npos is returned.
  std::string s(raw, len);
  size_t pos = s.find('Z');
  return pos;
}

int main(int argc, char **argv) {
  char buf[12];
  memset(buf, 0, sizeof(buf));
  FILE *f = fopen(argv[1], "rb");
  fread(buf, 1, sizeof(buf), f);
  fclose(f);

  size_t pos = func(buf, sizeof(buf));

  if (pos == std::string::npos) {
    printf("not found\n");
  } else {
    printf("found at %zu\n", pos);
  }
  return 0;
}

// SSO std::string find() where the needle is absent. Exercises the not-found
// branch of strindexof__process, still using the SSO buffer path that
// previously caused a fatal crash in findBuffer.
// Fix: when findBuffer returns null, synthesize a BufferOp from
// (str_addr, str_len) rather than asserting, since memchr always carries an
// explicit length that correctly bounds the searched region.

/* Setup */
// RUN: %clangxx_dfsan -g %opt -std=c++20 -mllvm -dfsan-rename-instrumented-fns=0 -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/cookies.dat > /dev/null

/* Verify SSO path: no operator new, memchr called on SSO buffer */
// RUN: %clangxx_dfsan -g %opt -std=c++20 -mllvm -dfsan-rename-instrumented-fns=0 -S -emit-llvm %s -o - | FileCheck %s

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

// CHECK-LABEL: define {{.*}} @_Z4funcPKcm
// CHECK:       call {{.*}} @__dfsw_memchr
