#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

/* Models libraw's get4(): read 4 bytes as little-endian uint32.
 * The return value is the assembled integer (data, not byte count). */
static uint32_t get4(FILE *fp) {
  unsigned char buf[4];
  fread(buf, 1, 4, fp);
  return (uint32_t)buf[0]
       | ((uint32_t)buf[1] << 8)
       | ((uint32_t)buf[2] << 16)
       | ((uint32_t)buf[3] << 24);
}

int main(int argc, char **argv) {
  FILE *ifp = fopen(argv[1], "rb");

  /* Get file size via ftell after SEEK_END (symbolic). */
  fseek(ifp, 0, SEEK_END);
  long fsize = ftell(ifp);
  fseek(ifp, 0, SEEK_SET);

  /* Read version byte (symbolic via fgetc, offset 0). */
  int ver = fgetc(ifp);

  /* Branch 1: ver == 6  — not taken (ver = 7). */
  if (ver == 6)
    fseek(ifp, 5, SEEK_CUR);

  /* Read 4-byte magic from current position (bytes 1–4). */
  uint32_t magic = get4(ifp);

  /* Branch 2: magic != fsize  — taken (0x45444342 != 9). */
  if (magic != (uint32_t)fsize) {
    void *p = malloc(4);
    sink((volatile unsigned char *)p, 4);
    free(p);
  }

  /* Branch 3: ver > 6  — taken (7 > 6). */
  if (ver > 6) {
    uint32_t data_offset = get4(ifp);
    void *p = malloc(data_offset);
    sink((volatile unsigned char *)p, data_offset);
    free(p);
  }

  return 0;
}

/* Models the parse_smal() pattern from libraw.  The version byte and the
 * 4-byte magic field are both symbolic; magic is compared against the
 * symbolic file size obtained via ftell.
 *
 * With Inputs/libraw_parse_smal.bin (9 bytes):
 *   byte 0   = 0x07           ver = 7 (symbolic via fgetc)
 *   bytes 1-4= 0x42434445     magic = 0x45444342 (little-endian, symbolic via fread bytes)
 *   bytes 5-8= 0x04000000     data_offset = 4 (little-endian, keeps malloc/sink small)
 *   fsize = 9                 (symbolic via ftell)
 *
 * Branch outcomes:
 *   ver == 6            NOT taken  -> constraint: zext(byte_0, 24) != 6
 *   magic != fsize      TAKEN      -> constraint: (byte expression) != file_size
 *   ver > 6             TAKEN      -> constraint: zext(byte_0, 24) > 6 */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/libraw_parse_smal.bin > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json
