#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

struct __attribute__((__packed__)) Header {
    uint8_t flags;    // byte 0 — will be tainted
    uint8_t padding;  // byte 1 — untainted
    uint8_t extra;    // byte 2 — untainted
    uint8_t tag;      // byte 3 — untainted
};

struct __attribute__((__packed__)) Header2 {
    uint8_t padding;  // byte 0 — untainted
    uint8_t padding2; // byte 1 — untainted
    uint8_t padding3; // byte 2 — untainted
    uint8_t flags;    // byte 3 — will be tainted
};

struct __attribute__((__packed__)) Header3 {
    uint8_t padding;  // byte 0 — untainted
    uint8_t flags1;   // byte 1 — will be tainted
    uint8_t padding2; // byte 2 — untainted
    uint8_t flags2;   // byte 3 — will be tainted
};

__attribute__((noinline))
uint32_t get_field(struct Header *hdr) {
    uint32_t raw;
    memcpy(&raw, hdr, sizeof(raw));
    return raw & 0xFF;
}

__attribute__((noinline))
uint32_t get_field2(struct Header2 *hdr) {
    uint32_t raw;
    memcpy(&raw, hdr, sizeof(raw));
    return (raw >> 24) & 0xFF;
}

__attribute__((noinline))
uint32_t get_field3(struct Header3 *hdr) {
    uint32_t raw;
    memcpy(&raw, hdr, sizeof(raw));
    return ((raw >> 8) & 0xFF) + ((raw >> 24) & 0xFF);
}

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

    // Case 1: byte 0 tainted, bytes 1-3 untainted
    struct Header hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.flags = in[0];

    uint32_t field = get_field(&hdr);

    void *p = sized_malloc(field + 1);
    use_mem(p);
    free(p);

    // Case 2: bytes 0-2 untainted, byte 3 tainted
    struct Header2 hdr2;
    memset(&hdr2, 0, sizeof(hdr2));
    hdr2.flags = in[1];

    uint32_t field2 = get_field2(&hdr2);

    void *q = sized_malloc(field2 + 1);
    use_mem(q);
    free(q);

    // Case 3: bytes 1 and 3 tainted, bytes 0 and 2 untainted (gap)
    struct Header3 hdr3;
    memset(&hdr3, 0, sizeof(hdr3));
    hdr3.flags1 = in[2];
    hdr3.flags2 = in[3];

    uint32_t field3 = get_field3(&hdr3);

    void *r = sized_malloc(field3 + 1);
    use_mem(r);
    free(r);

    return 0;
}

/* A load-i32 that spans tainted and untainted bytes should be handled by the
 * parser.  Previously, getLoadExpr returned nullopt for partially-tainted
 * loads, which cascaded into a fatal assertion in argument__process.
 *
 * Case 1: byte 0 is tainted, bytes 1-3 are untainted.
 * Case 2: bytes 0-2 are untainted, byte 3 is tainted (first byte untainted).
 * Case 3: bytes 1 and 3 are tainted, bytes 0 and 2 are untainted (gap).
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
