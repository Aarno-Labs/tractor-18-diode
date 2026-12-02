#include <stdio.h>
#include <stdlib.h>

static void sink(volatile unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) (void)p[i];
}

struct pair {
  long size;
  long count;
};

__attribute__((noinline))
struct pair make_pair(long size, long count) {
  return (struct pair){ .size = size, .count = count };
}

int main(int argc, char **argv) {
  FILE *fp = fopen(argv[1], "rb");

  long size, count;
  fread(&size, sizeof(long), 1, fp);
  fread(&count, sizeof(long), 1, fp);
  fclose(fp);

  struct pair p = make_pair(size, count);

  /* p.size == 3: branch NOT TAKEN */
  if (p.size != 3) {
    void *q = malloc(1);
    sink((volatile unsigned char *)q, 1);
    free(q);
    return 1;
  }

  /* p.count == 7: branch NOT TAKEN */
  if (p.count != 7) {
    void *q = malloc(1);
    sink((volatile unsigned char *)q, 1);
    free(q);
    return 2;
  }

  return 0;
}

/* Tests that tainted scalars survive an aggregate (struct) return.
 * make_pair() returns { i64, i64 } in the LLVM IR; the parser's
 * return__process must walk the insertvalue chain and forward the
 * per-field Ops to the caller's extractvalue uses so that the
 * branches on p.size and p.count see symbolic expressions.
 *
 * Input: aggregate_return.bin contains two little-endian int64 values:
 *   bytes  0-7:  size  = 3  (0x0000000000000003)
 *   bytes 8-15:  count = 7  (0x0000000000000007)
 *
 * make_pair returns { i64, i64 } built as:
 *   %.fca.0.insert = insertvalue { i64, i64 } poison, i64 %size,  0
 *   %.fca.1.insert = insertvalue { i64, i64 } ...,    i64 %count, 1
 *
 * Caller extracts fields:
 *   p.size  = extractvalue { i64, i64 } %call, 0  -> symbolic from bytes 0-7
 *   p.count = extractvalue { i64, i64 } %call, 1  -> symbolic from bytes 8-15
 *
 * Branch p.size != 3:  NOT TAKEN, path condition size  == 3
 * Branch p.count != 7: NOT TAKEN, path condition count == 7 */

/* Set-up */
// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/aggregate_return.bin > /dev/null

/* Check that insertvalue/extractvalue are present in the instrumented IR */
// RUN: %clang_dfsan -g %opt -S -emit-llvm %s -o - | FileCheck %s

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* A .gz output name gives the same JSON, gzip-compressed */
// RUN: %dfsan_parse %t.pb -output %t.dict.json.gz -branches
// RUN: gzip -dc %t.dict.json.gz > %t.gz.json
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.gz.json

/* A failed write is an error, not a silently truncated file */
// RUN: not %dfsan_parse %t.pb -output /dev/full -branches

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

// CHECK-LABEL: define {{.*}} @make_pair
// CHECK:         call void @dfsan_log_argument({{.*}}, i64 %count,
// CHECK:         call void @dfsan_log_argument({{.*}}, i64 %size,
// CHECK:         insertvalue { i64, i64 } {{.*}}, i64 %size,
// CHECK:         insertvalue { i64, i64 } {{.*}}, i64 %count,
// CHECK-LABEL: define {{.*}} @main
// CHECK:         extractvalue { i64, i64 } {{.*}}, 0
// CHECK:         extractvalue { i64, i64 } {{.*}}, 1
