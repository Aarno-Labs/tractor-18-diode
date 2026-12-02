#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

// Populate buf[0] with a computation over 'a' and buf[1..3] with a separate
// computation over 'b'.  noinline prevents the compiler from merging the two
// taint sources into a single store, so the subsequent 4-byte load across this
// buffer spans bytes from two distinct ExprOps.
__attribute__((noinline))
void fill_buf(uint8_t *buf, uint8_t a, uint8_t b) {
    uint32_t va = (uint32_t)a + 1;
    uint32_t vb = (uint32_t)b + 1;
    buf[0] = (uint8_t)va;
    buf[1] = (uint8_t)vb;
    buf[2] = (uint8_t)vb;
    buf[3] = (uint8_t)vb;
}

// noinline prevents the compiler from eliminating the malloc+free pair.
__attribute__((noinline))
void *sized_malloc(size_t sz) {
    return malloc(sz);
}

__attribute__((noinline))
void use_mem(void *p) {}

int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 1;
    uint8_t in[4];
    fread(in, 1, 4, f);
    fclose(f);

    uint8_t buf[4];
    fill_buf(buf, in[0], in[1]);

    // 4-byte load whose bytes come from two separate ExprOps:
    // byte 0 is from va (tainted by in[0]), bytes 1-3 are from vb (in[1]).
    uint32_t val;
    memcpy(&val, buf, sizeof(val));

    void *p = sized_malloc(val & 0xFF);
    use_mem(p);
    free(p);
    return 0;
}

/* Verify that a multi-byte load whose bytes were written by separate taint
 * sources is handled correctly: dfsan_parse should succeed and produce a
 * malloc sink whose expression spans both input bytes.
 */

// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS="trace_filename=%t.pb" %t.exe %S/Inputs/eight.dat > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -malloc -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -malloc -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

