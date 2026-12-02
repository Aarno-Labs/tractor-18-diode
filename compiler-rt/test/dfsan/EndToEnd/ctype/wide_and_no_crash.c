#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef unsigned __int128 u128;

__attribute__((noinline, optnone)) u128 apply_wide_mask(u128 val) {
  /* Mask with bits set in both halves so it survives as a wide AND */
  return val & (((u128)0x00FFFFFFFFFFFFFFULL << 64) | 0xFFFFFFFFFFFFFFFFULL);
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");
  uint8_t buf[16];
  fread(buf, 1, sizeof(buf), f);
  fclose(f);

  u128 val;
  memcpy(&val, buf, sizeof(val));

  u128 result = apply_wide_mask(val);
  printf("%llu\n", (unsigned long long)(result & 0xFFFFFFFFFFFFFFFFULL));

  return 0;
}

/*
 * Regression test: the ctype pattern detector in DFSan calls getZExtValue()
 * on every AND-with-constant it encounters.  When the constant is wider than
 * 64 bits (e.g. __int128 from OpenSSL curve448), the APInt assertion fires.
 * The fix checks APInt::getActiveBits() first, since ctype masks are 16-bit
 * values and anything wider cannot be a ctype pattern.
 */

/* Compile to IR and verify the wide AND survives instrumentation */
// RUN: %clang_dfsan -g %opt -S -emit-llvm %s -o - | FileCheck %s

/* Compile to object to confirm no crash */
// RUN: %clang_dfsan -g %opt -c %s -o /dev/null

// CHECK-LABEL: define {{.*}} @apply_wide_mask
// CHECK:       and i128
// CHECK-LABEL: define {{.*}} @main

