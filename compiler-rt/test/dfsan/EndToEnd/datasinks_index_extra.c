#include <stdint.h>

static uint32_t sizes[2];

void set_them(uint32_t sz1, uint32_t sz2) {
  sizes[sz1 % 2] = sz1;
  sizes[sz2 % 2] = sz2;
}

uint32_t use_them() {
  return sizes[0] + sizes[1];
}

/* This file is part of the test in datasinks_index.c
 *
 * To make lit happy we add a dummy RUN line that trivially passes
 */
// RUN: /bin/true

