; Test logging function-level static buffers
; RUN: opt < %s -p=dfsan -S | FileCheck %s
target datalayout = "e-m:e-i64:64-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

%struct.HasBuffer = type { i32, [20 x i8] }
%struct.NoBuffer = type { i32, i8*, i32 }

; Declare a local static buffer, check that we call the function to log it
define void @static_array() {
  ; CHECK-LABEL: static_array
  %local_buf = alloca [20 x i8]
  ; CHECK: %[[PTR_CAST:.*]] = ptrtoint ptr %local_buf to i64
  ; CHECK: tail call void @dfsan_log_alloc(i64 {{.*}}, i64 %[[PTR_CAST]])

  ret void
}

; Declare a local static struct with a static buffer in it, check that we call
; the function to log it
define void @static_struct() {
  ; CHECK-LABEL: static_struct
  %local = alloca %struct.HasBuffer
  ; CHECK: %[[PTR_CAST:.*]] = ptrtoint ptr %local to i64
  ; CHECK: tail call void @dfsan_log_alloc(i64 {{.*}}, i64 %[[PTR_CAST]])

  ret void
}

; Declare a local static struct without a static buffer in it, check that we
; don't try to log it
define void @static_struct_no_buf() {
  ; CHECK-LABEL: static_struct_no_buf
  %local = alloca %struct.NoBuffer
  ; CHECK-NOT: tail call void @dfsan_log_alloc({{.*}})

  ret void
}

define void @static_only_arrays_are_logged() {
  ; CHECK-LABEL: static_only_arrays_are_logged
  %not_a_buf = alloca i32
  ; CHECK-NOT: tail call void @dfsan_log_alloc({{.*}})

  ret void
}
