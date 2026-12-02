# !/bin/bash
# Take a small test case, and (re)generate its corresponding foo.c.master.json and
# foo.c.dict.master.json files. It's robust enough to output the calcs files in the
# test case's respective directory, e.g. running on Intrinsics/test.c would output
# to Intrinsics/Calcs.
#
# Not used during testing, but is very handy for adding new
# tests/updating existing tests' expected output
if [ $# -lt 3 ]; then
    echo "Usage: ./gen_master.sh [--stdin] [--taint-overreads] source.c [extra1.c ...] input_file parser_flags ..."
    echo "e.g."
    echo "./gen_master.sh memtransfer.c ../Inputs/memtransfer_input.bin -memtransfer -branches ..."
    echo "./gen_master.sh ifunc_ptr_branch.c ifunc_ptr_branch_extra.c Inputs/input.bin -branches ..."
    echo "./gen_master.sh --stdin scanf_dec_branch.c Inputs/digits.bin -branches ..."
    echo "./gen_master.sh --taint-overreads memcpy_overread.c Inputs/memcpy_overread_input.bin -overRead -branches -data ..."
    exit 1
fi

# Optional --stdin flag: redirect input file to stdin instead of passing as argument.
USE_STDIN=0
if [ "$1" = "--stdin" ]; then
    USE_STDIN=1
    shift
fi

# Optional --taint-overreads flag: set should_taint_overreads=true in DFSAN_OPTIONS.
TAINT_OVERREADS=0
if [ "$1" = "--taint-overreads" ]; then
    TAINT_OVERREADS=1
    shift
fi

# Optional --cflags <flags>: extra compiler flags (e.g. "-mllvm -dfsan-log-fshl-fshr").
EXTRA_CFLAGS=""
if [ "$1" = "--cflags" ]; then
    shift
    EXTRA_CFLAGS="$1"
    shift
fi

# Consume all leading .c/.cpp arguments as source files; the next argument is
# the input file and everything after that is passed to dfsan_parse.
SRC_LIST=""
while [ $# -gt 0 ]; do
    case "$1" in
        *.c|*.cpp) SRC_LIST="$SRC_LIST $1"; shift ;;
        *) break ;;
    esac
done
SRC_LIST="${SRC_LIST# }"  # trim leading space

if [ -z "$SRC_LIST" ]; then
    echo "ERROR: No source files provided"
    exit 1
fi

INP=$1
shift
ARGS="$@"

# Primary source determines output location and compiler.
SRC="${SRC_LIST%% *}"
SRC_DIR=$(dirname "$SRC")
FILENAME=$(basename "$SRC")
OUTPUT_DIR="$SRC_DIR/Calcs"

# Determine compiler based on primary file extension
EXTENSION="${SRC##*.}"
if [ "$EXTENSION" = "cpp" ]; then
    COMPILER="clang++"
    # The .dfsan suffix that DFSan appends to instrumented function names
    # breaks C++ name mangling: instrumented code gets mangled names with
    # .dfsan, but precompiled STL libraries don't, causing link failures.
    # C++20 suppresses libstdc++'s "extern template class basic_string<char>"
    # so std::string methods are instantiated locally and DFSan can instrument them.
    EXTRA_FLAGS="-mllvm -dfsan-rename-instrumented-fns=0 -std=c++20"
else
    COMPILER="clang"
    EXTRA_FLAGS=""
fi

# echo the commands for easier debugging
set -x

FLAGS="-g -fsanitize=dataflow -fuse-ld=lld -O2 -fno-unroll-loops -fno-vectorize -fno-slp-vectorize"

# Compile each source to an object file, then link.
OBJ_LIST=""
for S in $SRC_LIST; do
    OBJ="$S.o"
    $COMPILER $FLAGS $EXTRA_FLAGS $EXTRA_CFLAGS -c -o "$OBJ" "$S"
    if [ $? -ne 0 ]; then
        echo "ERROR: Couldn't compile $S"
        exit 1
    fi
    OBJ_LIST="$OBJ_LIST $OBJ"
done

$COMPILER $FLAGS $EXTRA_FLAGS -o $SRC.exe $OBJ_LIST
if [ $? -ne 0 ]; then
    echo "ERROR: Couldn't link program"
    exit 1
fi

DFSAN_EXTRA=""
if [ "$TAINT_OVERREADS" = "1" ]; then
    DFSAN_EXTRA=",should_taint_overreads=true"
fi

if [ "$USE_STDIN" = "1" ]; then
    DFSAN_OPTIONS="trace_filename=$SRC.pb$DFSAN_EXTRA" ./$SRC.exe < $INP
else
    DFSAN_OPTIONS="trace_filename=$SRC.pb$DFSAN_EXTRA" ./$SRC.exe $INP
fi
exit_code=$?
if [ $exit_code -ne 0 ]; then
    echo "ERROR: Program failed: $exit_code"
    exit 1
fi

mkdir -p "$OUTPUT_DIR"

dfsan_parse $SRC.pb -output "$OUTPUT_DIR/$FILENAME.dict.master.json" $ARGS --pretty-print
if [ $? -ne 0 ]; then
    echo "ERROR: Parsing failed (dictionary serializer)"
    exit 1
fi

dfsan_parse $SRC.pb -output "$OUTPUT_DIR/$FILENAME.inlined.master.json" $ARGS --use-dictionary-serializer=false --pretty-print
if [ $? -ne 0 ]; then
    echo "ERROR: Parsing failed (inlined expressions)"
    exit 1
fi

rm $OBJ_LIST $SRC.exe $SRC.pb
