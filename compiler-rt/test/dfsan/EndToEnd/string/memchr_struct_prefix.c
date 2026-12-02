#include <stdio.h>
#include <string.h>
#include <stdint.h>

// addArrays registers only ArrayType leaves. For this struct in LLVM IR
// ({ i64, [12 x i8] }), it registers [12 x i8] at &msg + 8 but skips
// the i64 prefix at &msg + 0. memchr called on &msg therefore passes an
// address that falls in the unregistered i64 field.
struct Message {
  uint64_t tag;
  char data[12];
};

char global_buf[100];

__attribute__((noinline)) void func(struct Message *msg) {
  // Search the entire struct for '=', starting from the tag field.
  char *found = memchr(msg, '=', sizeof(*msg));

  volatile int sz;
  if (found != NULL) {
    sz = found - (char *)msg;
  } else {
    sz = 0;
  }

  memcpy(global_buf, msg->data, sz < (int)sizeof(msg->data) ? sz : (int)sizeof(msg->data));
}

int main(int argc, char **argv) {
  struct Message msg;
  memset(&msg, 0, sizeof(msg));
  FILE *f = fopen(argv[1], "rb");
  fread(&msg, 1, sizeof(msg), f);
  fclose(f);

  func(&msg);

  printf("global_buf: %s\n", global_buf);
  return 0;
}

// memchr called on a struct pointer where str_addr falls in a non-ArrayType
// field (the i64 tag prefix). This is the C-level analogue of the SSO
// std::string bug: addArrays skips integral struct fields, so findBuffer
// returns null and previously caused a fatal crash in strindexof__process.
// Fix: when findBuffer returns null, synthesize a BufferOp from
// (str_addr, str_len) rather than asserting, since memchr always carries an
// explicit length that correctly bounds the searched region.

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
