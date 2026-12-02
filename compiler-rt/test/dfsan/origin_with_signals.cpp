// Check that stores in signal handlers are not recorded in origin history.
//
// Origin tracking uses ChainedOriginDepot that is not async signal safe, so we
// do not track origins inside signal handlers.
//
// NOTE: We disable symbolic logging on tests with origin tracking. The checks
// run against expected file offsets, which requires the symbolizer. However,
// we disable the symbolizer in DIODE due to known collisions on apps with
// zlib as a dependency. In particular, between the symbolizer's zlib and the
// instrumented app's zlib.
//
// NOTE: We also do not use origin tracking in our analysis, and this can help
// us be confident that we didn't unintentionally mess up original functionali-
// ty.

// RUN: %clangxx_dfsan -gmlt -mllvm -dfsan-track-origins=1 -mllvm -dfsan-disable-symbolic-logging %s -o %t && \
// RUN:     %run %t >%t.out 2>&1
// RUN: FileCheck %s < %t.out
//
// RUN: %clangxx_dfsan -gmlt -mllvm -dfsan-instrument-with-call-threshold=0 -mllvm -dfsan-track-origins=1 -mllvm -dfsan-disable-symbolic-logging %s -o %t && \
// RUN:     %run %t >%t.out 2>&1
// RUN: FileCheck %s < %t.out

#include <sanitizer/dfsan_interface.h>

#include <signal.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

int x, y, u;

void SignalHandler(int signo) {
  y = x;
  memcpy(&u, &y, sizeof(int));
}

int main(int argc, char *argv[]) {
  int z = 0;
  dfsan_set_label(8, &z, sizeof(z));
  x = z;

  signal(SIGHUP, SignalHandler);
  kill(getpid(), SIGHUP);
  signal(SIGHUP, SIG_DFL);

  dfsan_print_origin_trace(&u, nullptr);
  return 0;
}

// CHECK: Taint value 0x8 {{.*}} origin tracking ()
// CHECK: Origin value: {{.*}}, Taint value was stored to memory at
// CHECK-NOT: {{.*}} in SignalHandler.dfsan {{.*}}origin_with_signals.cpp{{.*}}

// CHECK: #0 {{.*}} in main {{.*}}origin_with_signals.cpp:[[@LINE-14]]

// CHECK: Origin value: {{.*}}, Taint value was created at
// CHECK: #0 {{.*}} in main {{.*}}origin_with_signals.cpp:[[@LINE-18]]
