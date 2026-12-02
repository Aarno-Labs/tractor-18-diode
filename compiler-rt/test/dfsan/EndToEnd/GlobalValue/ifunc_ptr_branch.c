#include <stdio.h>

typedef int (*fn_t)(int);

/* Implementation pointer is set in the extra TU (ifunc_ptr_branch_extra.c).
 * The resolver reads it directly — no function call — because the dynamic
 * linker calls the resolver before DFSAN initializes, so calling any
 * DFSAN-instrumented function from here would crash.  The no_sanitize
 * attribute ensures DFSAN does not instrument the resolver itself.
 * Reading an extern global pointer is safe because static data relocations
 * are processed before IFunc resolvers run. */
extern void *my_func_impl_ptr;
__attribute__((no_sanitize("dataflow")))
static void *my_func_resolver(void) { return my_func_impl_ptr; }
int my_func(int x) __attribute__((ifunc("my_func_resolver")));

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");
  /* fread directly into a function pointer so its bytes are tainted.
   * The optimizer cannot trace the value through fread, so the comparison
   * against @my_func survives to the IR. */
  fn_t fp = NULL;
  fread(&fp, sizeof(fp), 1, f);
  fclose(f);

  /* Branch: tainted fp vs GlobalIFunc @my_func.
   * IrToZ3 produces GVIFunc_my_func for the RHS.
   * fp = 0x0 (from file) != my_func -> branch NOT TAKEN. */
  if (fp == (fn_t)my_func) {
    volatile int r = fp(5);
    (void)r;
  }

  return 0;
}

/* Tests that IrToZ3 correctly handles a GlobalValue of type GlobalIFunc as an
 * operand to a symbolic comparison.
 *
 * Input file input.bin contains 8 zero bytes.
 * fread reads sizeof(fn_t) = 8 bytes directly into fp, tainting all 8 bytes.
 *
 * IR (at O2): icmp eq ptr %fp_loaded, @my_func  (GlobalIFunc)
 * visitValue(@my_func) -> GVIFunc_my_func (bv_const, 64-bit).
 * Full expression: symbolic_fp == GVIFunc_my_func.
 * fp = 0 != my_func -> branch NOT TAKEN.
 *
 * NOTE: GNU IFunc (__attribute__((ifunc(...)))) is Linux/ELF-only. */

/* Set-up */
// RUN: %clang_dfsan -g %opt -c -o %T/ifunc_ptr_branch.o %S/ifunc_ptr_branch.c && %clang_dfsan -g %opt -c -o %T/ifunc_ptr_branch_extra.o %S/ifunc_ptr_branch_extra.c && %clang_dfsan -g %opt %T/ifunc_ptr_branch.o %T/ifunc_ptr_branch_extra.o -o %t.exe
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/input.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

