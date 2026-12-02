#include <assert.h>
#include <stdio.h>
#include <stdint.h>

static char global_buf[100];

// CRC-16/MCRF4XX
static inline void crc_accumulate(uint8_t data, uint16_t *crcAccum) {
  uint8_t tmp;
  tmp = data ^ (uint8_t)(*crcAccum & 0xff);
  tmp ^= (tmp << 4);
  *crcAccum = (*crcAccum >> 8) ^ (tmp << 8) ^ (tmp << 3) ^ (tmp >> 4);
}

struct msg_state {
  uint16_t checksum;
  uint8_t padding[62];
};

void __attribute__((noinline)) init_state(struct msg_state *s) {
  s->checksum = 0xFFFF;
}

void __attribute__((noinline)) do_crc(struct msg_state *s, uint8_t data) {
  crc_accumulate(data, &s->checksum);
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  uint8_t buf[2];
  fread(buf, sizeof(uint8_t), 2, f);

  uint8_t x = buf[0]; // 8
  uint8_t y = buf[1]; // 8

  uint8_t crc_byte;
  fread(&crc_byte, sizeof(uint8_t), 1, f);

  struct msg_state state;
  init_state(&state);
  do_crc(&state, crc_byte);

  uint8_t idx = (uint8_t)(state.checksum & 0x3F);

  fread(global_buf, 1, x * y, f);

  printf("%c\n", global_buf[idx]);

  fclose(f);
  return 0;
}

/* fshl with mixed tainted/untainted operands.
 * At -O2 the compiler folds (*crcAccum>>8) ^ (tmp<<8) into llvm.fshl.i16.
 * The untainted load of *crcAccum is not logged (label==0), and the
 * same-shadow optimisation in the instrumenter skips BINARY_VAR_VAR for
 * every downstream binary (they all share the tainted byte's shadow).
 * The fshl intrinsic is never logged as BINARY_VAR_VAR either. So the
 * untainted operand has no expression anywhere the parser can find it.
 */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/fshl_mixed_16bit.dat > /dev/null

/* Check that fshl intrinsic with mixed tainted/untainted operands is present */
// RUN: %clang_dfsan -g %opt -S -emit-llvm %s -o - | FileCheck %s

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

// CHECK-LABEL: define {{.*}} @do_crc
// CHECK:       @llvm.fshl.i16(
