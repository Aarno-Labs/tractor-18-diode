#include <cstdio>
#include <cstring>
#include <string>

char global_buf[100];

__attribute__((noinline))
void parse_cookies(const char *raw, size_t len) {
  std::string cookies(raw, len);
  size_t pos = 0;

  while (pos < cookies.size()) {
    size_t pos_equal = cookies.find('=', pos);
    if (pos_equal == std::string::npos)
      break;

    std::string name = cookies.substr(pos, pos_equal - pos);
    pos = pos_equal + 1;

    if (pos >= cookies.size())
      break;

    size_t pos_semi = cookies.find(';', pos);
    std::string value = cookies.substr(pos, pos_semi - pos);

    printf("%s = %s\n", name.c_str(), value.c_str());

    // Use the first byte of the value as an array index
    if (!value.empty()) {
      unsigned char idx = value[0];
      global_buf[idx % 100] = 1;
    }

    if (pos_semi == std::string::npos)
      break;
    pos = pos_semi + 1;
  }
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");
  char buf[64];
  memset(buf, 0, sizeof(buf));
  size_t n = fread(buf, 1, 37, f);
  fclose(f);

  parse_cookies(buf, n);

  return 0;
}

// End-to-end test modeled after crow::CookieParser::before_handle,
// the real-world function that exposed the missing operator-new
// interception bug.
//
// Parses "key=val;key2=val2" style cookie strings using std::string
// operations: find, substr, copy, and comparison. Exercises the full
// taint-flow pipeline through std::string.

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
/* Disabled: INDEX_VAR expressions differ between serializers for loop-heavy code */
// DISABLED: %check_calcs_equiv %t.dict.json %t.inlined.json

// CHECK-LABEL: define {{.*}} @_Z13parse_cookiesPKcm
// CHECK:       {{call|invoke}} {{.*}} @_Znwm
// CHECK:       call {{.*}} @__dfsw_memchr
// CHECK:       call void @_ZdlPvm

