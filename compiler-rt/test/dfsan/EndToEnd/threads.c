#include <stdio.h>
#include <pthread.h>
#include <assert.h>
#include <stdlib.h>
#include <string.h>

struct shared {
  char *fn;
  unsigned char *data;
  unsigned long width;
  unsigned long height;
  unsigned char *image;
};

#define DATA_LEN 25

void *read_bytes(void *p) {
  struct shared *s = (struct shared *) p;
  FILE *f = fopen(s->fn, "rb");
  if (!f) {
    return (void *) 0;
  }

  s->data = malloc(DATA_LEN);
  if (!s->data) {
    return (void *) 0;
  }
  if (!fread(s->data, 1, DATA_LEN, f)) {
    return (void *) 0;
  }

  fclose(f);

  return (void *) 1;
}

unsigned long png_get_uint_31(unsigned char *b)
{
  unsigned int i = ((unsigned long)(*b) << 24) +
    ((unsigned long)(*(b + 1)) << 16) +
    ((unsigned long)(*(b + 2)) << 8) +
    (unsigned long)(*(b + 3));
  return i;
}

void *get_width(void *p) {
  struct shared *s = (struct shared *) p;
  assert (s->data);

  unsigned char *b = s->data + 16;
  s->width = png_get_uint_31(b);

  return (void *) 1;
}

void *get_height(void *p) {
  struct shared *s = (struct shared *) p;
  assert (s->data);

  unsigned char *b = s->data + 20;
  s->height = png_get_uint_31(b);

  return (void *) 1;
}

void *allocate(void *p) {
  struct shared *s = (struct shared *) p;

  assert(!s->image);

  s->image = calloc(s->width, s->height);
  assert(s->image);

  return (void *) 1;
}

int main(int argc, char **argv) {
  struct shared *s = malloc(sizeof(*s));
  s->fn = strdup(argv[1]);
  s->data = NULL;
  s->image = NULL;

  pthread_t pt;
  pthread_create(&pt, 0, read_bytes, (void *)s);

  void *read_bytes_ret;
  pthread_join(pt, &read_bytes_ret);

  assert(read_bytes_ret == (void *) 1);
  assert(s->data);

  // Even though we're writing to the same structure in parallel, this should be
  // safe since we're writing to different parts of the structure. Unless some
  // crazy optimization happens that writes things outside the bounds of each
  // field. Fingers crossed that's not possible.
  pthread_t pt_width, pt_height;

  pthread_create(&pt_width, 0, get_width, (void *)s);
  pthread_create(&pt_height, 0, get_height, (void *)s);

  void *get_width_ret;
  void *get_height_ret;

  pthread_join(pt_width, &get_width_ret);
  pthread_join(pt_height, &get_height_ret);

  assert(get_width_ret == (void *) 1);
  assert (s->width);

  assert(get_height_ret == (void *) 1);
  assert (s->height);

  printf("width %lu height %lu\n", s->width, s->height);

  pthread_create(&pt, 0, allocate, (void *)s);

  void *allocate_ret;
  pthread_join(pt, &allocate_ret);

  assert(allocate_ret == (void *) 1);
  assert(s->image);

  // Hopefully the optimizer doesn't force us to do anything with the image
  free(s->fn);
  free(s->data);
  free(s->image);
  free(s);

  return 0;
}

/* Test our threading support.
 *
 * - We spawn a number of threads
 * - One of them reads the data
 * - A couple do some computations
 * - The final one does an allocation to create a sink
 */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/cwebp-0.6.0.png.SEEDFILE.png > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -malloc -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -malloc -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

