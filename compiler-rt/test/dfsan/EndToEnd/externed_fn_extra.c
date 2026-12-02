#include <stdio.h>

void test(int i, int *buf) {
  if (i < 10) {
    printf("buf[%u] = %d\n", i, buf[i]);
  }
}

/* This file is part of the test in externed_fn.c
 *
 * To make lit happy we add a dummy RUN line that trivially passes
 */
// RUN: /bin/true

