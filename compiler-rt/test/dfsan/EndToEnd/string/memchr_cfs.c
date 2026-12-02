#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUFFER_SIZE 25

char fbuf[BUFFER_SIZE];

// This was the helper function on the critical path in cFS that uses memchr
size_t __attribute__((noinline)) OS_strnlen(const char *s, size_t maxlen)
{
    const char *end = (const char *)memchr(s, 0, maxlen);
    if (end != NULL)
    {
        /* actual length of string is difference */
        maxlen = end - s;
    }
    return maxlen;
}


void __attribute__((noinline)) my_strncpy(char *dst, char *src, int n) {
  size_t sz = OS_strnlen(src, n);
  memcpy(dst, src, sz);
  dst[sz] = 0;
}

int main(int argc, char **argv)
{
  // We want the null byte to be in the read-in file
  // We memset here so things will explode if it's not
  memset(fbuf, 1, BUFFER_SIZE);
  FILE *f = fopen(argv[1], "rb");
  fread(fbuf, 1, BUFFER_SIZE, f);
  fclose(f);

  size_t sz = strlen(fbuf);
  printf("Read string of size %lu\n", strlen(fbuf));

  printf("Calling strcpy\n");
  char str[BUFFER_SIZE];

  my_strncpy(str, fbuf, 20);

  printf("Got %s\n", str);
  return 0;
}

/* Test case for memchr */ 

/* Setup */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/hello.txt > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -memtransfer -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -memtransfer -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
