#include <cstdio>
#include <cstring>
#include <string>

__attribute__((noinline)) int func(const char *raw, size_t len) {
  // SSO path (len = 12): find() calls memchr on the SSO buffer, which
  // addArrays never registered. strindexof__process synthesizes a BufferOp
  // and creates a 64-bit IndexExpr for the return value.
  std::string s(raw, len);
  size_t pos = s.find('=');

  // pos is now a 64-bit symbolic value. The STORE of pos onto the stack
  // causes State.Memory[&pos + I] = MemWrite{ExprOp(IndexExpr_bv64), I}
  // for I in [0, 8).
  //
  // memcmp with s2 = (char*)&pos hands mem_compare__process a MemWrite
  // whose ExprOp::Expr is bv(64), not bv(8). getExprForByte returns the
  // full 64-bit expression, so ByteEqual = (bv8 == bv64) is a null Z3 expr
  // (sort mismatch), and AllEqual && ByteEqual asserts with
  // "a.is_bool() && b.is_bool()".
  int result = memcmp(raw, reinterpret_cast<const char *>(&pos), sizeof(pos));
  printf("result: %d\n", result);
  return result;
}

int main(int argc, char **argv) {
  char buf[12];
  memset(buf, 0, sizeof(buf));
  FILE *f = fopen(argv[1], "rb");
  fread(buf, 1, sizeof(buf), f);
  fclose(f);
  func(buf, sizeof(buf));
  return 0;
}

// SSO std::string find() whose return value (a 64-bit IndexExpr) is stored
// on the stack, then used as the s2 argument to memcmp. Before the fix,
// getExprForByte on an ExprOp wider than 8 bits returned the raw expression
// instead of extracting the correct byte slice, causing a Z3 sort-mismatch
// assertion in mem_compare__process.

/* Setup */
// RUN: %clangxx_dfsan -g %opt -std=c++20 -mllvm -dfsan-rename-instrumented-fns=0 -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/cookies.dat > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
