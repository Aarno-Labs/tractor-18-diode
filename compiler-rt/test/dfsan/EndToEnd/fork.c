#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include <sys/wait.h>
#include <unistd.h>

static char global_buf[100];

int8_t __attribute__((noinline)) addition(int8_t a, int8_t b) {
  return a + b;
}

int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb");

  int8_t buf[2];
  fread(buf, sizeof(int8_t), 2, f);

  int8_t x = 2;
  int8_t y = buf[1]; // 5

  fread(global_buf, 1, x * y, f); 

  pid_t child1 = fork();
  if (child1 < 0) {
    perror("Fork failed");
    return 1;
  }

  if (child1 == 0) {
    printf("PID %d (Child 1): Starting work\n", getpid());
    printf("Reading element in child process 1: %c\n",
           global_buf[addition(x, y) - 1]);
    printf("PID %d (Child 1): Work complete\n", getpid());

    return 0;
  }

  pid_t child2 = fork();
  if (child2 < 0) {
    perror("Fork failed");
    return 1;
  }

  if (child2 == 0) {
    printf("PID %d (Child 2): Starting work\n", getpid());
    printf("Reading element in child process 2: %c\n",
           global_buf[addition(x, y) - 2]);
    printf("PID %d (Child 2): Work complete\n", getpid());

    return 0;
  }

  printf("Reading element in parent process: %c\n", global_buf[addition(x, y)]);

  int status;
  waitpid(child1, &status, 0);
  printf("PID %d (Parent): Child 1 completed with status %d\n", 
         getpid(), WEXITSTATUS(status)); 

  waitpid(child2, &status, 0);
  printf("PID %d (Parent): Child 2 completed with status %d\n", 
         getpid(), WEXITSTATUS(status)); 

  fclose(f);

  printf("PID %d (Parent): All work complete\n", getpid());

  return 0;
}

/* Test our fork support.
 *
 * - Parent process reads tainted data from a file into global buffer
 * - Parent forks child processes
 * - Children accesses global buffer
 */

// RUN: %clang_dfsan -g %opt -o %t.exe %s
// RUN: DFSAN_OPTIONS=trace_filename=%t.pb %t.exe %S/Inputs/fork.dat > /dev/null

/* Parse and validate dictionary serializer symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.dict.json -index
// RUN: %validate_dict_calcs -r %S/Calcs/`basename %s`.dict.master.json -t %t.dict.json

/* Parse and validate inlined symbolic expressions */
// RUN: %dfsan_parse %t.pb -output %t.inlined.json -index --use-dictionary-serializer=false
// RUN: %validate_inlined_calcs -r %S/Calcs/`basename %s`.inlined.master.json -t %t.inlined.json

/* Check equivalence between dict and inlined expressions */
// RUN: %check_calcs_equiv %t.dict.json %t.inlined.json

