# -*- Python -*-

import os

# Setup config name.
config.name = "DataFlowSanitizer" + config.name_suffix

# Setup source root.
config.test_source_root = os.path.dirname(__file__)

# Setup default compiler flags used with -fsanitize=dataflow option.
# and put the dfsan logging bytecode in the test output folder instead of /tmp
clang_dfsan_cflags = ["-fsanitize=dataflow"] + [config.target_cflags,
                      "-mllvm", "-dfsan-bytecode-loc=%T"]

# Add coverage instrumentation if building with LLVM_BUILD_INSTRUMENTED_COVERAGE
# This enables collection of DFSan runtime library coverage during tests
if getattr(config, 'llvm_build_instrumented_coverage', False):
    clang_dfsan_cflags.extend(["-fprofile-instr-generate", "-fcoverage-mapping"])

clang_dfsan_cxxflags = config.cxx_mode_flags + clang_dfsan_cflags


def build_invocation(compile_flags):
    return " " + " ".join([config.clang] + compile_flags) + " "


config.substitutions.append(("%clang_dfsan ", build_invocation(clang_dfsan_cflags)))
config.substitutions.append(("%clangxx_dfsan ", build_invocation(clang_dfsan_cxxflags)))
config.substitutions.append( ("%clang ", config.clang + " ") )
config.substitutions.append( ("%dfsan_parse ", "%s -bytecode-loc=%%T " % config.dfsan_parse) )
config.substitutions.append( ("%dfsan_parse_cmd", config.dfsan_parse) )

# Default test suffixes.
config.suffixes = [".c", ".cpp"]

# DataFlowSanitizer tests are currently supported on Linux only.
if not (config.host_os in ["Linux"] and config.target_arch in ["aarch64", "x86_64", "loongarch64"]):
    config.unsupported = True
