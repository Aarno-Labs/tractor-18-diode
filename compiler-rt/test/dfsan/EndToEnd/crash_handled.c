#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <signal.h>
#include <unistd.h>

int main(int argc, const char *argv[])
{
  FILE *f = fopen(argv[1], "rb");

  unsigned char buf[25];
  const int read1 = fread(buf, sizeof(unsigned char),
                          25, f);

  unsigned char *b = buf + 16;

  unsigned int width = ((unsigned int)(*b) << 24) +
                        ((unsigned int)(*(b + 1)) << 16) +
                        ((unsigned int)(*(b + 2)) << 8) +
                        (unsigned int)(*(b + 3));

  b += 4;

  unsigned int height = ((unsigned int)(*b) << 24) +
                        ((unsigned int)(*(b + 1)) << 16) +
                        ((unsigned int)(*(b + 2)) << 8) +
                        (unsigned int)(*(b + 3));


  unsigned char *image = NULL;

  image = calloc(width, height);

  fread(image, 1, width * height, f);
  fclose(f);

  // Kill ourselves to test that the log buffer gets
  // flushed out to disk properly
  kill(getpid(), SIGSEGV);

  printf("%c\n", image[10]);
  free(image);

  return 0;
}

/* Tests that we fully dump our buffer on a deadly signal */
// RUN: %clang_dfsan -g %opt -o %t.exe %s

/* At run time check a message is printed that the program crashed */
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb not %run %t.exe %S/Inputs/cwebp-0.6.0.png.SEEDFILE.png 2>&1 | FileCheck %s -check-prefix=CRASH
//
// CRASH: Got deadly signal, dumping current buffer
// CRASH: ABORTING due to signal 11 Exit value: 139

/* XXX: Check symbolic expressions */

