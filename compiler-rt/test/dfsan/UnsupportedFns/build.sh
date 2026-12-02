clang -g -O2 -c -o unknown_uninstrumented_extra.o unknown_uninstrumented_extra.c
clang -g -fsanitize=dataflow -mllvm -dfsan-rename-instrumented-fns=0 -mllvm -dfsan-abilist=unknown_abilist.txt -O2 -c -o unknown_uninstrumented.o unknown_uninstrumented.c
clang -g -fsanitize=dataflow -fuse-ld=lld -O2 -o unknown_uninstrumented.c.exe unknown_uninstrumented.o unknown_uninstrumented_extra.o
