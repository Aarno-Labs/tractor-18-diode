#include <stdio.h>

/* A constant global array.  Its address is a link-time relocatable, so a
 * ConstantExpr GEP off it stays in the IR rather than folding to a literal. */
static const int TABLE[4] = {10, 20, 30, 40};

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");
  /* fread directly into a pointer so its bytes are tainted.
   * The optimizer cannot see through fread, so the comparison against
   * &TABLE[2] (a ConstantExpr GEP off a constant GlobalVariable) is not
   * simplified and stays in the IR. */
  const int *p = NULL;
  fread(&p, sizeof(p), 1, f);
  fclose(f);

  /* Branch: tainted p vs &TABLE[2].
   * In the IR the RHS is getelementptr(@TABLE, 0, 2) — a ConstantExpr GEP.
   * visitGEPOp calls visitValue(@TABLE); TABLE is a constant GlobalVariable so
   * InstToExpr::lookupExprFor returns nullopt, falling through to the base-
   * class GlobalVariable case -> GVVar_TABLE (bv_const, 64-bit).
   * GEP result: GVVar_TABLE + 8.
   * Full expression: symbolic_p == GVVar_TABLE + 8.
   * p = 0x0 (from file) != &TABLE[2] -> branch NOT TAKEN. */
  if (p == &TABLE[2]) {
    volatile int r = *p;
    (void)r;
  }

  return 0;
}

/* Tests that IrToZ3 correctly handles a constant GlobalVariable as the base
 * of a ConstantExpr GEP operand in a symbolic comparison.
 *
 * Input file input.bin contains 8 zero bytes.
 * fread reads sizeof(p) = 8 bytes directly into p, tainting all 8 bytes.
 *
 * IR (at O2): icmp eq ptr %p_loaded, getelementptr([4 x i32], ptr @TABLE, i64 0, i64 2)
 * visitGEPOp -> visitValue(@TABLE) -> GVVar_TABLE -> GVVar_TABLE + 8.
 * Full expression: symbolic_p == GVVar_TABLE + 8.
 * p = 0 != &TABLE[2] -> branch NOT TAKEN. */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/input.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

