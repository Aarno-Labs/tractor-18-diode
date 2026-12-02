#include "sockets_test.h"
#include <stdbool.h>

// A dummy function to make the compiler think that we're using the
// data we malloc
void __attribute__((noinline)) use_data(char *data) {
  // Without this printf clang will optimize out the call to this function
  // and the malloc/free :(
  fprintf(stderr, "using data: %p\n", data);
}

static inline int set_non_block(int fd) {
  // Mark the socket as non-blocking so we don't hang if the
  // client never connects or doesn't send data.
  int flags = fcntl(fd, F_GETFL);
  if (flags == -1) {
    perror("Could not get file flags");
    close(fd);
    return EXIT_FAILURE;
  }

  if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1) {
    perror("Couldn't set server socket as non-blocking");
    close(fd);
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

static int server_stream_setup(struct sockaddr_un *addr,
                               int *serverfd_out) {
  int serverfd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (serverfd == -1) {
    perror("Couldn't open socket");
    return EXIT_FAILURE;
  }

  if (set_non_block(serverfd) == EXIT_FAILURE) {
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

  if (listen(serverfd, 0) == -1) {
    perror("Couldn't listen");
    cleanup();
    return EXIT_FAILURE;
  }

#undef cleanup

  *serverfd_out = serverfd;
  return EXIT_SUCCESS;
}

static int server_stream_accept(int serverfd,
                                int *clientfd_out) {
  struct sockaddr_un peer_addr;
  socklen_t peer_addr_size = sizeof(struct sockaddr_un);
  int clientfd;

#define cleanup() // We do empty cleanup and let the caller do the work

  try_server_op(
    clientfd = accept(serverfd, (struct sockaddr *)&peer_addr,
                      &peer_addr_size),
    "Couldn't accept",
    "No client yet",
    "Client didn't connect",
    cleanup
  );

#undef cleanup

  // Set the client socket to be non-blocking to prevent hangs
  if (set_non_block(clientfd) == EXIT_FAILURE) {
    close(clientfd);
    return EXIT_FAILURE;
  }

  *clientfd_out = clientfd;

  return EXIT_SUCCESS;
}

static int server_stream_accept4(int serverfd,
                                 int *clientfd_out) {
  struct sockaddr_un peer_addr;
  socklen_t peer_addr_size = sizeof(struct sockaddr_un);
  int clientfd;

#define cleanup() // We do empty cleanup and let the caller do the work

  // With accept4 we can set the clientfd to be non-blocking in one
  // fell swoop
  try_server_op(
    clientfd = accept4(serverfd, (struct sockaddr *)&peer_addr,
                       &peer_addr_size, SOCK_NONBLOCK),
    "Couldn't accept",
    "No client yet",
    "Client didn't connect",
    cleanup
  );

#undef cleanup

  *clientfd_out = clientfd;

  return EXIT_SUCCESS;
}

// Tests that our recvmsg custom wrapper works with stream-oriented sockets
// We also leverage this test to test our accept custom wrapper.
static int server_stream_recvmsg(struct sockaddr_un *addr) {
  int serverfd;
  int clientfd;

  if (server_stream_setup(addr, &serverfd) == EXIT_FAILURE) {
    return EXIT_FAILURE;
  }

#define cleanup()                                                              \
  close(serverfd);                                                             \
  unlink(addr->sun_path);

  if (server_stream_accept(serverfd, &clientfd) == EXIT_FAILURE) {
    cleanup();
    return EXIT_FAILURE;
  }

#undef cleanup
#define cleanup()                                                              \
  close(serverfd);                                                             \
  close(clientfd);                                                             \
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

  // First test with MSG_PEEK.
  ssize_t total;
  try_server_op(
    total = recvmsg(clientfd, &msg, MSG_PEEK),
    "Couldn't MSG_PEEK recvmsg",
    "No client data yet for recvmsg",
    "Client didn't send data for recvmsg",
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

  // This is a fake malloc so we can compare the expression from MSG_PEEK
  // to a real recvmsg.
  fprintf(stderr, "Allocating peeked %lu bytes from recvmsg\n", len);
  char *data = malloc(len);
  use_data(data);
  free(data);

  // Reset the buffers before we do the real read.
  memset(buf1, 0, SERVER_BUF_SIZE);
  memset(buf2, 0, SERVER_BUF_SIZE);

  // Now do the real read. The symbolic expressions for the
  // two mallocs should be the same. Since MSG_PEEK worked
  // this should work too, so it's safe to not do a retry block.
  total = recvmsg(clientfd, &msg, 0);
  if (total == -1) {
    perror("Couldn't recvmsg");
    cleanup();
    return EXIT_FAILURE;
  }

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
    // We can't assert because that won't clean things up
    fprintf(stderr, "FATAL: Malloc length from recvmsg should have been tainted\n");
    cleanup();
    return EXIT_FAILURE;
  }

  fprintf(stderr, "Allocating %lu bytes\n", len);
  data = malloc(len);
  use_data(data);
  free(data);

  cleanup();
#undef cleanup

  return EXIT_SUCCESS;
}

// Tests that our recv custom wrapper works with stream-oriented sockets.
// We also leverage this test to test our accept4 custom wrapper.
static int server_stream_recv(struct sockaddr_un *addr) {
  int serverfd;
  int clientfd;

  if (server_stream_setup(addr, &serverfd) == EXIT_FAILURE) {
    return EXIT_FAILURE;
  }

#define cleanup()                                                              \
  close(serverfd);                                                             \
  unlink(addr->sun_path);

  if (server_stream_accept4(serverfd, &clientfd) == EXIT_FAILURE) {
    cleanup();
    return EXIT_FAILURE;
  }

#undef cleanup
#define cleanup()                                                              \
  close(serverfd);                                                             \
  close(clientfd);                                                             \
  unlink(addr->sun_path);

  char buf[SERVER_BUF_SIZE];
  // Make sure the buffer is untainted to begin with
  memset(buf, 0, SERVER_BUF_SIZE);

  // call recv() to read size to malloc.
  size_t len;

  // First test with MSG_PEEK.
  ssize_t total;
  try_server_op(
    total = recv(clientfd, buf, sizeof(len), MSG_PEEK),
    "Couldn't MSG_PEEK recv",
    "No client data yet for recv",
    "Client didn't send data for recv",
    cleanup
  );

  if (verify_recv(buf, sizeof(len), total) == EXIT_FAILURE) {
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
    fprintf(stderr, "FATAL: Malloc length from recv should have been tainted\n");
    cleanup();
    return EXIT_FAILURE;
  }

  // This is a fake malloc so we can compare the expression from MSG_PEEK
  // to a real recv.
  fprintf(stderr, "Allocating peeked %lu bytes from recv\n", len);
  char *data = malloc(len);
  use_data(data);
  free(data);

  // Reset the buffer before we do the real read.
  memset(buf, 0, SERVER_BUF_SIZE);

  // Now do the real read. The symbolic expressions for the
  // two mallocs should be the same. Since MSG_PEEK worked
  // this should work too, so it's safe to not do a retry block.
  total = recv(clientfd, buf, sizeof(len), 0);
  if (total == -1) {
    perror("Couldn't recv");
    cleanup();
    return EXIT_FAILURE;
  }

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

  fprintf(stderr, "Allocating %lu bytes\n", len);
  data = malloc(len);

  // Now read in the data, so we can get an input sink
  try_server_op(
    total = recv(clientfd, data, len, 0),
    "Couldn't recv data",
    "No real client data yet for recv",
    "Client didn't send real data for recv",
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

// if send_data is true we will actually send some data to the server. This is simply
// a side-effect of not wanting to make the recvmsg server code more complicated,
// while at the same time generating a data sink in the recv server code (which is
// way easier than recvmsg).
static int client_stream(struct sockaddr_un *addr, bool send_data) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd == -1) {
    perror("Couldn't open socket");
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

  if (send_data) {
    char buffer[CLIENT_DATA_SIZE];
    memset(buffer, 'A', CLIENT_DATA_SIZE);

    if (send(fd, buffer, CLIENT_DATA_SIZE, 0) == -1) {
      perror("Couldn't send data");
      cleanup();
      return EXIT_FAILURE;
    }
  }

  cleanup();
#undef cleanup

  return EXIT_SUCCESS;
}

static inline int client_stream_recvmsg(struct sockaddr_un *addr) {
  // We pass false for send_data because we haven't implemented
  // input sinks for recvmsg.
  return client_stream(addr, false);
}

static inline int client_stream_recv(struct sockaddr_un *addr) {
  // We pass true for send_data so that we can get an input sink
  // for the recv call.
  return client_stream(addr, true);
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

  run_test(my_addr, server_stream_recvmsg, client_stream_recvmsg);
  run_test(my_addr, server_stream_recv, client_stream_recv);

  exit(EXIT_SUCCESS);
}

/* Test for:
 * - tainting data that comes from stream-oriented sockets.
 * - input sinks.
 * - data sinks associated with input sinks.
 * - socket, accept and accept4 custom wrappers.
 *
 * We have a client and a server that exchange some data using two different
 * mechanisms (recvmsg and recv), and we check that taint is propagating as
 * expected.
 *
 * For the case that uses recv, we also check that the right input sinks are
 * created, and that a data sink associated with that input sink is properly
 * created.
 *
 * Test heavily based on the example in the bind(2) manpage.
 *
 * We use local UNIX sockets instead of network ones for simplicity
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

