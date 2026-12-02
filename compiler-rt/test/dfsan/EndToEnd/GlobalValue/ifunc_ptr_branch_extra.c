/* This file is part of the test in ifunc_ptr_branch.c.
 *
 * To make lit happy we add a dummy RUN line that trivially passes.
 */
// RUN: /bin/true

__attribute__((noinline)) static int impl_a(int x) { return x + 1; }

/* Global pointer to the implementation, read by my_func_resolver in the main
 * TU.  Initialized via static data relocation (before IFunc resolvers run),
 * so the resolver can safely read it without any function calls. */
void *my_func_impl_ptr = (void *)impl_a;
