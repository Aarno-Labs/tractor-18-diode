#ifndef _SOCKETS_TEST_H

#define _SOCKETS_TEST_H

#define _GNU_SOURCE	       /* for accept4 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>

#include <sanitizer/dfsan_interface.h>

#define SERVER_BUF_SIZE 10
#define CLIENT_DATA_SIZE 1000

// Verifies that the recvmsg call did its work properly
// - tainted_buf is the buffer that should have tainted data
// - untainted_buf is an extra buffer we passed to recvmsg but
// shouldn't have been tainted (because we didn't read enough data
// to spill into it)
// - expected_len is how much data we expected to read (and also how much of
// tainted_buf should be tainted)
// - actual_len is how much data was actually read. It should be the same
// as expected_len or we will fail.
//
// Both buffers are assumed to be of size SERVER_BUF_SIZE
//
// returns EXIT_FAILURE if something doesn't verify. We don't use assert to
// give a chance to the test code to clean things up (e.g. remove local
// unix socket from the filesystem).
//
// static required for C code, otherwise we get "undefined references". This
// wouldn't be needed for C++.
// We could have also add an extern ... declaration to the C file
// https://stackoverflow.com/a/34140421
static inline int verify_recvmsg(char *tainted_buf, char *untainted_buf,
                                 size_t expected_len, size_t actual_len) {
  if (actual_len != expected_len) {
    fprintf(stderr, "FATAL: Client didn't send enough data, expected %lu got %ld\n",
            expected_len, actual_len);
    return EXIT_FAILURE;
  }

  if (dfsan_read_label(tainted_buf, expected_len) == 0) {
    fprintf(stderr, "FATAL: Data read from recvmsg should have been tainted\n");
    return EXIT_FAILURE;
  }

  // make sure the rest of the buffer didn't get tainted
  char *untainted = tainted_buf + expected_len;
  if (dfsan_read_label(untainted, SERVER_BUF_SIZE - expected_len) != 0) {
    fprintf(stderr,
            "FATAL: recvmsg shouldn't have tainted past the data that was read\n");
    return EXIT_FAILURE;
  }

  // make sure the 2nd buffer didn't get tainted
  if (dfsan_read_label(untainted_buf, SERVER_BUF_SIZE) != 0) {
    fprintf(stderr, "FATAL: recvmsg shouldn't have tainted the second buffer\n");
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

// Verifies that the recv call did its work properly
// - tainted_buf is the buffer that should have tainted data
// - expected_len is how much data we expected to read (and also how much of
// tainted_buf should be tainted)
// - actual_len is how much data was actually read. It should be the same
// as expected_len or we will fail.
//
// The buffer is assumed to be of size SERVER_BUF_SIZE
//
// returns EXIT_FAILURE if something doesn't verify. We don't use assert to
// give a chance to the test code to clean things up (e.g. remove local
// unix socket from the filesystem).
//
// static required for C code, otherwise we get "undefined references". This
// wouldn't be needed for C++.
// We could have also add an extern ... declaration to the C file
// https://stackoverflow.com/a/34140421
static inline int verify_recv(char *tainted_buf, size_t expected_len,
                              size_t actual_len) {
  if (actual_len != expected_len) {
    fprintf(stderr, "FATAL: Client didn't send enough data for recv, "
            "expected %lu got %ld\n", expected_len, actual_len);
    return EXIT_FAILURE;
  }

  if (dfsan_read_label(tainted_buf, expected_len) == 0) {
    fprintf(stderr, "FATAL: Data read from recv should have been tainted\n");
    return EXIT_FAILURE;
  }

  // make sure the rest of the buffer didn't get tainted
  char *untainted = tainted_buf + expected_len;
  if (dfsan_read_label(untainted, SERVER_BUF_SIZE - expected_len) != 0) {
    fprintf(stderr,
            "FATAL: recv shouldn't have tainted past the data that was read\n");
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

// A macro to deal with non-blocking operation.
// - op is the function call you want to make which may fail temporarily due
// to non-blocking behavior
// - errno_check is the check to do to see if the operation should be retried
// or not. if errno_check evaluates to True, the operation will be aborted.
// - perror_msg is the message to print if the call failed for another reason
// - retry_msg is the message to print if we're retrying the operation again
// (after sleeping a bit)
// - fatal_msg is the message to print if we ran out of retry attempts.
// - cleanup is a function or macro to call when things go bad.
//
// Has to be a macro so we can pass any function call as op.
#define try_op(op, errno_check, perror_msg, retry_msg, fatal_msg, cleanup) do {\
  int _retries = 10;                                                           \
  do {                                                                         \
    if ((op) != -1) {                                                          \
      break;                                                                   \
    }                                                                          \
    if (errno_check) {                                                         \
      fprintf(stderr, "[%lu] " perror_msg ": %s", time(NULL), strerror(errno)); \
      cleanup();                                                               \
      return EXIT_FAILURE;                                                     \
    }                                                                          \
    fprintf(stderr, "[%lu] " retry_msg " (attempt %d errno %d)\n",             \
            time(NULL), _retries, errno);                                      \
    sleep(2);                                                                  \
    --_retries;                                                                \
  } while (_retries > 0);                                                      \
                                                                               \
  if (_retries <= 0) {                                                         \
    fprintf(stderr, "[%lu] FATAL: " fatal_msg "\n", time(NULL));               \
    cleanup();                                                                 \
    return EXIT_FAILURE;                                                       \
  }                                                                            \
} while (0)

#define try_server_op(op, perror_msg, retry_msg, fatal_msg, cleanup)           \
  try_op(                                                                      \
    op,                                                                        \
    errno != EAGAIN && errno != EWOULDBLOCK,                                   \
    perror_msg,                                                                \
    retry_msg,                                                                 \
    fatal_msg,                                                                 \
    cleanup                                                                    \
  )

// We check for ECONNREFUSED to work around a possible race condition where
// the client tries to connect after the server has done bind but before
// it has done listen, aaaagh
#define try_client_op(op, perror_msg, retry_msg, fatal_msg, cleanup)           \
  try_op(                                                                      \
    op,                                                                        \
    errno != ENOENT && errno != ECONNREFUSED,                                  \
    perror_msg,                                                                \
    retry_msg,                                                                 \
    fatal_msg,                                                                 \
    cleanup                                                                    \
  )

#define run_test(my_addr, server_fn, client_fn) do {                           \
  fprintf(stderr, "Running test with " #server_fn " and " #client_fn "\n");    \
  pid_t id = fork();                                                           \
  if (id == -1) {                                                              \
    perror("Couldn't fork");                                                   \
    exit(EXIT_FAILURE);                                                        \
  }                                                                            \
                                                                               \
  if (id == 0) {                                                               \
    exit(client_fn(&my_addr));                                                 \
  }                                                                            \
                                                                               \
  int exit_code = server_fn(&my_addr);                                         \
                                                                               \
  int status;                                                                  \
  if (wait(&status) == -1) {                                                   \
    perror("Couldn't wait");                                                   \
    exit(EXIT_FAILURE);                                                        \
  }                                                                            \
                                                                               \
  if (!WIFEXITED(status) || (WEXITSTATUS(status) != EXIT_SUCCESS)) {           \
    fprintf(stderr, "Client for " #client_fn " didn't exit correctly\n");      \
    exit(EXIT_FAILURE);                                                        \
  }                                                                            \
                                                                               \
  if (exit_code != EXIT_SUCCESS) {                                             \
    fprintf(stderr, "Server for " #server_fn " didn't finish correctly\n");    \
    exit(exit_code);                                                           \
  }                                                                            \
} while(0)

#endif /* end of include guard: _SOCKETS_TEST_H */
