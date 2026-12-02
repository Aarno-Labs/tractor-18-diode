#include <stdio.h>

typedef int (*fn_t)(int);

__attribute__((noinline)) int add_one(int x) { return x + 1; }

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");
  /* fread directly into a function pointer so its bytes are tainted.
   * The optimizer cannot trace the value through fread, so the comparison
   * against @add_one.dfsan is not constant-folded and survives to the IR. */
  fn_t fp = NULL;
  fread(&fp, sizeof(fp), 1, f);
  fclose(f);

  /* Branch: tainted fp vs Function GlobalValue @add_one.dfsan.
   * IrToZ3 produces GVFunc_add_one.dfsan for the RHS.
   * fp = 0x0 (from file) != add_one -> branch NOT TAKEN. */
  if (fp == add_one) {
    volatile int r = fp(5);
    (void)r;
  }

  return 0;
}

/* Tests that IrToZ3 correctly handles a GlobalValue of type Function as an
 * operand to a symbolic comparison.
 *
 * Input file input.bin contains 8 zero bytes.
 * fread reads sizeof(fn_t) = 8 bytes directly into fp, tainting all 8 bytes.
 *
 * IR (at O2): icmp eq ptr %fp_loaded, @add_one.dfsan
 * visitValue(@add_one.dfsan) -> GVFunc_add_one.dfsan (bv_const, 64-bit).
 * Full expression: symbolic_fp == GVFunc_add_one.dfsan.
 * fp = 0 != add_one -> branch NOT TAKEN. */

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

