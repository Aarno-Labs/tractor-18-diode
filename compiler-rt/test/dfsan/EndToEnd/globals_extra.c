#include <stdio.h>

static char buf[1024];

struct A {
  int b;
  char buf[1024];
} st_buf;

struct C {
  int i;
  struct A a;
} nested_st;

void fill_it_buf(FILE *f, int len) {
  fread(buf, 1, len, f);
}

int get_it_buf(int idx) {
  return buf[idx];
}

void fill_it_st(FILE *f, int len) {
  fread(st_buf.buf, 1, len, f);
}

int get_it_st(int idx) {
  return st_buf.buf[idx];
}

void fill_it_nested_st(FILE *f, int len) {
  fread(nested_st.a.buf, 1, len, f);
}

int get_it_nested_st(int idx) {
  return nested_st.a.buf[idx];
}

/* This file is part of the test in globals.c.
 *
 * To make lit happy we add a dummy RUN line that trivially passes
 */
// RUN: /bin/true

