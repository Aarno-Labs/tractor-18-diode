#include <cstdio>
#include <cstring>
#include <string>

char global_buf[100];

__attribute__((noinline)) void func(const char *raw, size_t len) {
  // SSO path: len <= 15 means _M_p = &s + 16 (start of union.anon's i64 field).
  // find() calls memchr(_M_p, '=', len), so str_addr falls in the i64 field,
  // which addArrays never registered (it only registers [8 x i8] at &s + 24).
  std::string s(raw, len);
  size_t pos = s.find('=');

  if (pos != std::string::npos) {
    memcpy(global_buf, raw, pos);
  }
}

int main(int argc, char **argv) {
  char buf[12];
  memset(buf, 0, sizeof(buf));
  FILE *f = fopen(argv[1], "rb");
  fread(buf, 1, sizeof(buf), f);
  fclose(f);

  func(buf, sizeof(buf));

  printf("global_buf: %s\n", global_buf);
  return 0;
}

// SSO std::string find() where the found character flows into a branch and
// a memcpy sink. The string length (12) keeps _M_p in the SSO buffer
// (union.anon's i64 prefix), which addArrays does not register, so
// strindexof__process's findBuffer call previously produced a fatal crash.
// Fix: when findBuffer returns null, synthesize a BufferOp from
// (str_addr, str_len) rather than asserting, since memchr always carries an
// explicit length that correctly bounds the searched region.

/* Setup */
// RUN: %clangxx_dfsan -g %opt -std=c++20 -mllvm -dfsan-rename-instrumented-fns=0 -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/cookies.dat > /dev/null

/* Verify SSO path: no operator new, memchr called on SSO buffer */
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
// CHECK:       call {{.*}} @__dfsw_memchr
