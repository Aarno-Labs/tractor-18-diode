/* This file is part of the test in unknown_uninstrumented.c
 *
 * To make lit happy we add a dummy RUN line that trivially passes
 */
// RUN: /bin/true

unsigned long __attribute__((noinline))
png_get_uint_31_external(unsigned char *b)
{
  unsigned int i = ((unsigned long)(*b) << 24) +
    ((unsigned long)(*(b + 1)) << 16) +
    ((unsigned long)(*(b + 2)) << 8) +
    (unsigned long)(*(b + 3));
  return i;
}

unsigned long __attribute__((noinline))
use_width(unsigned long width1, unsigned long width2,
          unsigned long (*use_fn)(unsigned long)) {
  unsigned long new_width = use_fn(width2);
  return new_width;
}

// Same as use_width but will not be in the abilist. The
// plan is:
// - tainted will be tainted
// - not_tainted will not be tainted
// - we will pass not_tainted to use_fn.
// - use_fn will find that its value is tainted even though
// it shouldn't be. It's reusing the tls variables from
// the function that called us.
unsigned long __attribute__((noinline))
use_width_unknown(unsigned long tainted, unsigned long not_tainted,
                        unsigned long (*use_fn)(unsigned long)) {
  unsigned long new_width = use_fn(not_tainted);
  return new_width;
}
