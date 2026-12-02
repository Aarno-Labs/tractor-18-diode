#include "sockets_test.h"

// A dummy function to make the compiler think that we're using the
// data we malloc
void __attribute__((noinline)) use_data(char *data) {
  // Without this printf clang will optimize out the call to this function
  // and the malloc/free :(
  fprintf(stderr, "using data: %p\n", data);
}

// A test with datagrams and recvmsg so we can check that MSG_TRUNC is handled
// correctly.
// We first read the data size so we get the malloc sink, then we read
// a bunch of data (more than we can handle) and test that MSG_TRUNC
// was handled properly.
int server_dgram_recvmsg(struct sockaddr_un *addr) {
  int serverfd = socket(AF_UNIX, SOCK_DGRAM, 0);
  if (serverfd == -1) {
    perror("Couldn't open socket");
    return EXIT_FAILURE;
  }

  // Mark the socket as non-blocking so we don't hang if the
  // client never connects or doesn't send data.
  int flags = fcntl(serverfd, F_GETFL);
  if (flags == -1) {
    perror("Could not get file flags");
    close(serverfd);
    return EXIT_FAILURE;
  }

  if (fcntl(serverfd, F_SETFL, flags | O_NONBLOCK) == -1) {
    perror("Couldn't set server socket as non-blocking");
    close(serverfd);
    return EXIT_FAILURE;
  }

  if (bind(serverfd, (struct sockaddr *)addr,
           sizeof(struct sockaddr_un)) == -1) {
    perror("Couldn't bind socket");
    close(serverfd);
    return EXIT_FAILURE;
  }

#define cleanup()                                                              \
  close(serverfd);                                                             \
  unlink(addr->sun_path);

  char buf1[SERVER_BUF_SIZE];
  char buf2[SERVER_BUF_SIZE];

  // Make sure the buffers are untainted to begin with
  memset(buf1, 0, SERVER_BUF_SIZE);
  memset(buf2, 0, SERVER_BUF_SIZE);

  struct iovec iovs[2];
  iovs[0].iov_base = buf1;
  iovs[0].iov_len = SERVER_BUF_SIZE;
  iovs[1].iov_base = buf2;
  iovs[1].iov_len = SERVER_BUF_SIZE;

  struct msghdr msg;
  msg.msg_name = NULL;
  msg.msg_namelen = 0;
  msg.msg_iov = iovs;
  msg.msg_iovlen = 2;
  msg.msg_control = NULL;
  msg.msg_controllen = 0;
  msg.msg_flags = 0;

  // call recvmsg() to read size to malloc.
  size_t len;

  ssize_t total;
  try_server_op(
    total = recvmsg(serverfd, &msg, MSG_TRUNC),
    "Couldn't MSG_TRUNC recvmsg for data size",
    "No client data size yet",
    "Client didn't send data size for MSG_TRUNC test",
    cleanup
  );

  if (verify_recvmsg(buf1, buf2, sizeof(len), total) != EXIT_SUCCESS) {
    cleanup();
    return EXIT_FAILURE;
  }

  memcpy(&len, buf1, sizeof(len));

  if (!len) {
    fprintf(stderr, "FATAL: Invalid length from client %lu\n", len);
    cleanup();
    return EXIT_FAILURE;
  }

  if (dfsan_get_label(len) == 0) {
    fprintf(stderr, "FATAL: Malloc length from recvmsg should have been tainted\n");
    cleanup();
    return EXIT_FAILURE;
  }

  fprintf(stderr, "Allocating %lu bytes here %d\n", len, __LINE__);
  char *data = malloc(len);

  // Reset the buffers before we read the data
  memset(buf1, 0, SERVER_BUF_SIZE);
  memset(buf2, 0, SERVER_BUF_SIZE);

  // We know the client is going to send us more data than we have
  // space for. Use MSG_TRUNC to know the real size and test that
  // the instrumentation is doing the right thing in that case.
  try_server_op(
    total = recvmsg(serverfd, &msg, MSG_TRUNC),
    "Couldn't MSG_TRUNC recvmsg",
    "No client data yet",
    "Client didn't send data for MSG_TRUNC test",
    cleanup
  );

  if (total != CLIENT_DATA_SIZE) {
    // This shouldn't happen
    fprintf(stderr, "FATAL: MSG_TRUNC didn't work or the client is coocoo. "
            "We expected %d bytes to be reported by recvmsg, "
            "and only got %ld\n", CLIENT_DATA_SIZE, total);
    cleanup();
    return EXIT_FAILURE;
  }

  if (dfsan_read_label(buf1, SERVER_BUF_SIZE) == 0) {
    // We can't assert because that won't clean things up
    fprintf(stderr, "FATAL: Data read from recvmsg should have been tainted "
            "(1st buffer)\n");
    cleanup();
    return EXIT_FAILURE;
  }

  if (dfsan_read_label(buf2, SERVER_BUF_SIZE) == 0) {
    // We can't assert because that won't clean things up
    fprintf(stderr, "FATAL: Data read from recvmsg should have been tainted "
            "(2nd buffer)\n");
    cleanup();
    return EXIT_FAILURE;
  }

  // We don't read all the data sent by the client. Hopefully that's ok
  memcpy(data, buf1, SERVER_BUF_SIZE);
  memcpy(data + SERVER_BUF_SIZE, buf2, SERVER_BUF_SIZE);

  use_data(data);
  free(data);

  cleanup();
#undef cleanup

  return EXIT_SUCCESS;
}

// Tests that our recvfrom custom wrapper works with datagram sockets.
int server_dgram_recvfrom(struct sockaddr_un *addr) {
  int serverfd = socket(AF_UNIX, SOCK_DGRAM, 0);
  if (serverfd == -1) {
    perror("Couldn't open socket");
    return EXIT_FAILURE;
  }

  // Mark the socket as non-blocking so we don't hang if the
  // client never connects or doesn't send data.
  int flags = fcntl(serverfd, F_GETFL);
  if (flags == -1) {
    perror("Could not get file flags");
    close(serverfd);
    return EXIT_FAILURE;
  }

  if (fcntl(serverfd, F_SETFL, flags | O_NONBLOCK) == -1) {
    perror("Couldn't set server socket as non-blocking");
    close(serverfd);
    return EXIT_FAILURE;
  }

  if (bind(serverfd, (struct sockaddr *)addr,
           sizeof(struct sockaddr_un)) == -1) {
    perror("Couldn't bind socket");
    close(serverfd);
    return EXIT_FAILURE;
  }

#define cleanup()                                                              \
  close(serverfd);                                                             \
  unlink(addr->sun_path);

  char buf[SERVER_BUF_SIZE];
  // Make sure the buffer is untainted to begin with
  memset(buf, 0, SERVER_BUF_SIZE);

  // call recvfrom() to read size to malloc.
  size_t len;
  struct sockaddr_un client_addr;
  socklen_t client_addr_len = sizeof(client_addr);
  memset(&client_addr, 0, client_addr_len);

  ssize_t total;
  try_server_op(
    total = recvfrom(serverfd, buf, sizeof(len), 0, &client_addr,
                     &client_addr_len),
    "Couldn't recvfrom for data size",
    "No client data size yet",
    "Client didn't send data size for recvfrom test",
    cleanup
  );

  if (verify_recv(buf, sizeof(len), total) != EXIT_SUCCESS) {
    cleanup();
    return EXIT_FAILURE;
  }

  memcpy(&len, buf, sizeof(len));

  if (!len) {
    fprintf(stderr, "FATAL: Invalid length from client %lu\n", len);
    cleanup();
    return EXIT_FAILURE;
  }

  if (dfsan_get_label(len) == 0) {
    // We can't assert because that won't clean things up
    fprintf(stderr, "FATAL: Malloc length from recv should have been tainted\n");
    cleanup();
    return EXIT_FAILURE;
  }

  // Verify that the client_addr and client_addr_len are not tainted
  if ((dfsan_read_label(&client_addr, sizeof(client_addr)) != 0) ||
      (dfsan_read_label(&client_addr_len, sizeof(client_addr_len)) != 0)) {
    // We can't assert because that won't clean things up
    fprintf(stderr, "FATAL: Client address from recvfrom should not have been "
                    "tainted\n");
    cleanup();
    return EXIT_FAILURE;
  }

  fprintf(stderr, "Allocating %lu bytes\n", len);
  char *data = malloc(len);

  // Now read in the data so we can get an input sink
  client_addr_len = sizeof(client_addr);
  try_server_op(
    total = recvfrom(serverfd, data, len, 0, &client_addr, &client_addr_len),
    "Couldn't recvfrom data",
    "No real client data yet for recvfrom",
    "Client didn't send real data for recvfrom",
    cleanup
  );

  if (total != len) {
    fprintf(stderr, "Didn't get all client data. Expected %lu got %lu", len, total);
    cleanup();
    return EXIT_FAILURE;
  }

  use_data(data);
  free(data);

  cleanup();
#undef cleanup

  return EXIT_SUCCESS;
}


int client_dgram(struct sockaddr_un *addr) {
  int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
  if (fd == -1) {
    perror("Couldn't open datagram socket");
    return EXIT_FAILURE;
  }

#define cleanup()                                                              \
  close(fd)

  try_client_op(
    connect(fd, (struct sockaddr *)addr, sizeof(struct sockaddr_un)),
    "Couldn't connect",
    "Server not around yet, waiting",
    "Couldn't connect to server",
    cleanup
  );

  size_t size = CLIENT_DATA_SIZE;
  if (send(fd, &size, sizeof(size), 0) == -1) {
    perror("Couldn't send size");
    cleanup();
    return EXIT_FAILURE;
  }

  char buffer[CLIENT_DATA_SIZE];
  memset(buffer, 'A', CLIENT_DATA_SIZE);

  // Hopefully this doesn't get merged into the send above. Otherwise
  // the test will fail.
  if (send(fd, buffer, CLIENT_DATA_SIZE, 0) == -1) {
    perror("Couldn't send data");
    cleanup();
    return EXIT_FAILURE;
  }

  cleanup();
#undef cleanup

  return EXIT_SUCCESS;
}

int main(int argc, char *argv[])
{
  if (argc != 2) {
    fprintf(stderr, "Usage: %s /path/to/socket\n", argv[0]);
    exit(EXIT_FAILURE);
  }

  fprintf(stderr, "using socket: %s\n", argv[1]);

  struct sockaddr_un my_addr;;
  memset(&my_addr, 0, sizeof(struct sockaddr_un));
  my_addr.sun_family = AF_UNIX;
  strncpy(my_addr.sun_path, argv[1], sizeof(my_addr.sun_path) - 1);

  run_test(my_addr, server_dgram_recvmsg, client_dgram);
  run_test(my_addr, server_dgram_recvfrom, client_dgram);

  exit(EXIT_SUCCESS);
}

/* Test for tainting data that comes from datagram-oriented sockets.
 * We have a client and a server that exchange some data, and we check
 * that taint is propagating as expected. Test heavily based on the
 * example in the bind(2) manpage.
 *
 * We use local UNIX sockets for simplicity
 */

/* Setup */
// RUN: %clang_dfsan -g -O2 -o %t.exe %s
/* HACK ALERT: When running the tests in jenkins/docker the socket path becomes
 * too long (it cannot be more than 108 characters) so instead of passing the
 * fullpath we pass a relative path which ideally is shorter */
// RUN: cwd=`pwd` && DFSAN_OPTIONS=trace_filename=%t.pb %t.exe `realpath %t --relative-to=$cwd`.socket

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -malloc -input -data -branches
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -malloc -input -data -branches --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

