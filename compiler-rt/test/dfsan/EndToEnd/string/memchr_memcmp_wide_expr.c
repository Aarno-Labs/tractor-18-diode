#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUFFER_SIZE 25

__attribute__((noinline)) int func(char *buf, size_t len) {
  // malloc'd buffer: malloc__process calls addMappedMemory, so findBuffer
  // succeeds and strindexof__process creates a 64-bit IndexExpr for ptr.
  char *ptr = memchr(buf, 'W', len);

  // ptr is a 64-bit symbolic value. The STORE of ptr onto the stack causes
  // State.Memory[&ptr + I] = MemWrite{ExprOp(IndexExpr_bv64), I} for I in
  // [0, 8). memcmp with (char*)&ptr as s2 hands mem_compare__process a
  // MemWrite whose ExprOp::Expr is bv(64), not bv(8). getExprForByte returns
  // the full 64-bit expression, so ByteEqual = (bv8 == bv64) is a null Z3
  // expr and AllEqual && ByteEqual asserts.
  int result = memcmp(buf, (const char *)&ptr, sizeof(ptr));
  printf("result: %d\n", result);
  return result;
}

int main(int argc, char **argv) {
  char *buf = malloc(BUFFER_SIZE);
  memset(buf, 0, BUFFER_SIZE);
  FILE *f = fopen(argv[1], "rb");
  fread(buf, 1, BUFFER_SIZE, f);
  fclose(f);

  func(buf, BUFFER_SIZE);
  free(buf);
  return 0;
}

// Latent bug in getExprForByte: when an ExprOp wider than 8 bits is stored
// to memory, markMemory records MemWrite{ExprOp(wide_expr), byte_offset} for
// each covered byte. getExprForByte ignored the offset and returned the full
// expression instead of extracting the correct byte slice. This triggers with
// a plain malloc'd buffer and memchr — no SSO or C++ required.
// Fix: mirror the byte-extraction logic already in getLoadExpr — when
// ExprOp::Expr is a bitvector wider than 8 bits, return E.extract(Hi, Lo)
// using the same offset arithmetic.

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/hello.txt > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
