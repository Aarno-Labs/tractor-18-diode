/* A test program for crossing from instrumented functions into
 * uninstrumented ones and back.
 *
 * This is making sure we properly support two scenarios:
 * - Calling an uninstrumented function that's not in the abilist which returns
 *   a value. We assume that the function is instrumented and we read the taint from
 *   the return TLS variable. If a real instrumented function was called before this
 *   one, we will reuse the value from it and propagate the taint incorrectly. See
 *   the call to png_get_uint_31_external.
 * - Passing an instrumented function pointer to an uninstrumented function. When using
 *   the TLS method for propagating taint information, the instrumented function will
 *   incorrectly reuse the TLS variables from a previous function call, propagating
 *   taint incorrectly. See test_args()
 *
 * This also shows that we don't support a 3rd scenario:
 * - calling an instrumented function from an unknown uninstrumented function which
 *   in turn was called by an instrumented function. Since we don't know the
 *   second function is uninstrumented, we won't clear the TLS variables, and the 3rd
 *   function will incorrectly reuse them. See test_args_broken().
 * The uninstrumented code is in unknown_uninstrumented_extra.c.
 */

// We hardcode the filenames to avoid confusion
// RUN: %clang_dfsan -mllvm -dfsan-rename-instrumented-fns=0 -mllvm -dfsan-abilist=%S/unknown_abilist.txt -O2 -c -o %T/unknown_uninstrumented.o %S/unknown_uninstrumented.c
// RUN: %clang -O2 -c -o %T/unknown_uninstrumented_extra.o %S/unknown_uninstrumented_extra.c
// RUN: %clang_dfsan -O2 %T/unknown_uninstrumented.o %T/unknown_uninstrumented_extra.o -o %t.exe

// RUN: %t.exe %S/input.bin > /dev/null

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>

#include <sanitizer/dfsan_interface.h>

extern unsigned long png_get_uint_31_external(unsigned char*);
extern unsigned long use_width(unsigned long, unsigned long,
                               unsigned long (*use_fn)(unsigned long));
extern unsigned long use_width_unknown(unsigned long, unsigned long,
                                       unsigned long (*use_fn)(unsigned long));

unsigned char* __attribute__((noinline)) read_bytes(const char *fn) {
  FILE *f = fopen(fn, "rb");

  unsigned char* buf = malloc(25);
  const int read1 = fread(buf, 1, 25, f);

  fclose(f);

  return buf;
}

unsigned long __attribute__((noinline))
png_get_uint_31(unsigned char b1, unsigned char b2, unsigned char b3, unsigned char b4) {
  unsigned int i = ((unsigned long)(b1) << 24) +
    ((unsigned long)(b2) << 16) +
    ((unsigned long)(b3) << 8) +
    (unsigned long)(b4);
  return i;
}

unsigned long __attribute__((noinline))
do_something(unsigned long width) {
  // We're called through an uninstrumented function so our arguments
  // shouldn't be tainted.
  assert(dfsan_get_label(width) == 0);
  return width * width;
}

void __attribute__((noinline))
test_args(unsigned long tainted1, unsigned long tainted2) {
  // use_width needs to be in the abilist to trigger the clearing of
  // the tls variables, to avoid do_something from reusing
  // those variables.
  unsigned long new_val = use_width(tainted1, tainted2,
                                    do_something);

  assert(dfsan_get_label(new_val) == 0);
}

unsigned long __attribute__((noinline))
do_something_broken(unsigned long value) {
  // value shouldn't be tainted because we were called through
  // an uninstrumented function but since we have no way to
  // known that (the function is not on the abilist) we do
  // get the taint.
  assert(dfsan_get_label(value) != 0);
  return value * value;
}

void __attribute__((noinline))
test_args_broken(unsigned long tainted, unsigned long not_tainted) {
  // this test shows that we don't currently have a solution for the following
  // case:
  // - call uninstrumented function not on the abilist
  // - that function calling an instrumented function.
  // because we don't have a way to know that the first function
  // is not instrumented.
  assert(dfsan_get_label(tainted) != 0);
  assert(dfsan_get_label(not_tainted) == 0);

  unsigned long new_val = use_width_unknown(tainted, not_tainted,
                                            do_something_broken);

  // And since new_val is computed from the passed values to
  // do_something_broken it will also be incorrectly tainted.
  assert(dfsan_get_label(new_val) != 0);
}

int main(int argc, char **argv) {
  unsigned char *bytes = read_bytes(argv[1]);

  // Read width with corrent endianess
  unsigned char *b   = bytes+16;
  dfsan_label width_label = 1;
  dfsan_set_label(width_label, b, 4);
  unsigned long width = png_get_uint_31(*b, *(b+1), *(b+2), *(b+3));

  // Make sure we're starting off well #paranoia
  assert(dfsan_get_label(width) == width_label);
  b += 4;
  dfsan_label height_label = 2;
  dfsan_set_label(height_label, b, 4);

  // Call a function that's uninstrumented and also not in the blacklist
  // after we called an instrumented function. We shouldn't reuse the
  // taint label from the previous call
  unsigned long height = png_get_uint_31_external(b);

  assert(dfsan_get_label(height) == 0);

  // Taint height again before passing it to the args test function.
  dfsan_set_label(height_label, &height, sizeof(height));

  test_args(width, height);

  // paranoia: make sure the taint didn't get lost
  assert(dfsan_get_label(width) == width_label);
  assert(dfsan_get_label(height) == height_label);

  // Now clear the height label to test the case we don't support.
  dfsan_set_label(0, &height, sizeof(height));

  test_args_broken(width, height);

  free(bytes);

  return 0;
}
