//===- DFSanMain.cpp - main() function ------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
// Defines a main() that supports the same interface as LibFuzzer. With
// this we're able to run dfsan on application fuzzer targets.
//===----------------------------------------------------------------------===//

#include <stdio.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>

// Taken from libfuzzer. Without this, clang doesn't compile this file
// correctly (gcc does) and we don't get a main in the final static
// library
#define ATTRIBUTE_INTERFACE __attribute__((visibility("default")))

extern "C" {
// This function should be defined by the user.
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size);
// Need this, otherwise when building with clang, the name of main will
// be mangled as if it was a C++ function and the linker will complain that
// there's an undefined reference to main when passing -fsanitize=dataflow-main
// libfuzzer doesn't have to do this, and looking at the output of nm main's
// name doesn't get mangled, and I have no clue why that is. Oh well.
ATTRIBUTE_INTERFACE int main(int argc, char **argv);
}  // extern "C"

// Parses command line the hard way. I tried using similar functions to
// what libfuzzer has which use c++, std::string and vectors and
// are super nice, but I got in trouble when linking with programs
// because we're missing the C++ STL and operator new/delete. I
// tried to look into how the hell libfuzzer does it but their
// CMake foo is 10 levels above mine.
//
// So we're back in C land.
static char * ParseCommandLine(int Argc, char **Argv) {
  // We only support processing one input file at a time. However, oss-fuzz
  // always passes in a folder as the last argument where the "corpus"
  // is supposed to be found. To avoid deviating too much from oss-fuzz
  // functionality/ we still accept the corpus folder, then ignore
  // completely. If all goes according to plan, InputFiles[0] will
  // have the file we want to process, and InputFiles[1] will have the
  // to-be-ignored corpus folder. Anything else, and we will scream loudly.
  //
  // It's unclear how we would support more than one input file. Since
  // it's all in the same process, DFSan would need to know to start
  // generating a new trace file for each new input file. We could also
  // fork, and then DFSan would need to append the PID to the trace file
  // name (or have some other way to identify it). For Aikido, we don't
  // really need this functionality.
  char *InputFiles[2] = { NULL, NULL };
  int InputFileIdx = 0;
  char *InputFile = NULL;

  for (int I = 1; I < Argc; ++I) {
    // Ignore all flags for now. This gives us compatibility with libFuzzer
    // which oss-fuzz needs. We also don't support using -- to delimit
    // arguments that should be "passed on" since we have nothing to
    // pass those on to? If we ever change that we may also want to look
    // into adding support for -ignore_remaining_args (see
    // compiler-rt/lib/fuzzer/FuzzerFlags.def)
    if (Argv[I][0] == '-') {
      continue;
    }

    if (InputFileIdx == 2) {
      printf("ERROR: Don't know how to process more than one input file, sorry\n");
      exit(1);
    }
    InputFiles[InputFileIdx++] = Argv[I];
  }

  if (InputFileIdx != 2) {
    printf("ERROR: Didn't get enough expected number of positional arguments\n"
           "ERROR: Expected to get 2, the input file and corpus folder, and\n"
           "ERROR: instead got %d\n", InputFileIdx);
    exit(1);
  }

  InputFile = strdup(InputFiles[0]);
  return InputFile;
}

ATTRIBUTE_INTERFACE int main(int argc, char **argv) {
  if(argc < 2) {
    printf("ERROR: Not enough arguments passed\n\n");
    printf("Usage: %s [flags] input_file1 [input_file2 ...]\n\n", argv[0]);
    printf("Currently we ignore all passed flags. They're in place\n"
           "for compatibility with libFuzzer\n");
    return 1;
  }

  char *InputFile = ParseCommandLine(argc, argv);
  assert(InputFile);

  struct stat St;
  if (stat(InputFile, &St)) {
    perror("Couldn't stat input file to figure out its size");
    free(InputFile);
    return 1;
  }
  size_t Size = St.st_size;
  uint8_t *Data = (uint8_t *) malloc(Size);
  if (!Data) {
    perror("Couldn't allocate memory");
    free(InputFile);
    return 1;
  }

  FILE *F = fopen(InputFile, "rb");
  if (!F) {
    perror("Couldn't open input file");
    free(InputFile);
    free(Data);
    return 1;
  }

  free(InputFile);

  if (fread(Data, 1, Size, F) != Size) {
    perror("Couldn't read data");
    fclose(F);
    free(Data);
    return 1;
  }

  fclose(F);

  int Ret = LLVMFuzzerTestOneInput(Data, Size);

  free(Data);
  return Ret;
}
