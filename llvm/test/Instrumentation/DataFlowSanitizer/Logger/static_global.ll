; Test logging global static buffers
; RUN: opt < %s -p=dfsan -S | FileCheck %s
target datalayout = "e-m:e-i64:64-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

%struct.HasBuffer = type { i32, [20 x i8] }
%struct.NoBuffer = type { i32, i8*, i32 }

; a local buffer, should be assigned an ID and logged
@buf_local = internal global [100 x i8] zeroinitializer
; CHECK-LABEL: buf_local
; CHECK: !dfsan.id
; an external buffer, should be assigned an ID and logged
@buf_extern = external local_unnamed_addr global [20 x i8]
; CHECK-LABEL: buf_extern
; CHECK: !dfsan.id
; a global struct with a buffer, should be assigned an ID and logged
@st_buf = common local_unnamed_addr global %struct.HasBuffer zeroinitializer
; CHECK-LABEL: st_buf
; CHECK: !dfsan.id
; a global struct without a buffer, shouldn't be assigned an ID nor logged
@st_nobuf = common local_unnamed_addr global %struct.NoBuffer zeroinitializer
; CHECK-LABEL: st_nobuf
; CHECK-NOT: !dfsan.id

; other things that shouldn't be logged nor get ids.
; a constant string
@const_str = private unnamed_addr constant [8 x i8] c"a string"
; CHECK-LABEL: const_str
; CHECK-NOT: !dfsan.id
; global ints
@extern_int = external global i64
; CHECK-LABEL: extern_int
; CHECK-NOT: !dfsan.id
; a dfsan variable
@__dfsan_op_id_tls = external thread_local(initialexec) global i64
; CHECK-LABEL: __dfsan_op_id_tls
; CHECK-NOT: !dfsan.id
; a dfsan array
@__dfsan_arg_tls = external thread_local(initialexec) global [64 x i16]
; CHECK-LABEL: __dfsan_arg_tls
; CHECK-NOT: !dfsan.id

; The function that will do the logging of the global variables is added
; to the global constructors
; CHECK: @llvm.global_ctors = appending global [1 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 1, ptr @__dfsan_log_global_buffers, ptr null }]

define void @foo() {
  ret void
}

; CHECK: define internal void @__dfsan_log_global_buffers() {
; CHECK-NEXT: call void @dfsan_log_alloc(i64 {{.*}}, i64 ptrtoint (ptr @buf_local to i64))
; CHECK-NEXT: call void @dfsan_log_alloc(i64 {{.*}}, i64 ptrtoint (ptr @buf_extern to i64))
; CHECK-NEXT: call void @dfsan_log_alloc(i64 {{.*}}, i64 ptrtoint (ptr @st_buf to i64))
; CHECK-NOT: call void @dfsan_log_alloc({{.*}} @st_nobuf {{.*}})
; CHECK-NOT: call void @dfsan_log_alloc({{.*}} @const_str {{.*}})
; CHECK-NOT: call void @dfsan_log_alloc({{.*}} @extern_int {{.*}})
; CHECK-NOT: call void @dfsan_log_alloc({{.*}} @__dfsan_op_id_tls {{.*}})
; CHECK-NOT: call void @dfsan_log_alloc({{.*}} @__dfsan_arg_tls {{.*}})
; CHECK-NEXT: ret void
; CHECK-NEXT: }
