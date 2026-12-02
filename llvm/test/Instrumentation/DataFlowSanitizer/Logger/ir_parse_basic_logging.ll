; RUN: opt < %s -passes=dfsan -S | FileCheck %s
; RUN: opt < %s -passes=dfsan -dfsan-propagate-unsupported-taint -S | FileCheck %s
target datalayout = "e-m:e-i64:64-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

declare noalias i8* @read_bytes(i8* %fn)

define i64 @getWidth(i64 %w, i64 %h) {
entry:
  ;CHECK: {{.*}} @dfsan_log_fn_start
  ;CHECK: {{.*}} @dfsan_log_argument
  ;CHECK: {{.*}} @dfsan_log_argument
  %mul = mul i64 %h, %w
  ;CHECK: {{.*}} @dfsan_log_binary_or_cmp
  %add = add i64 %mul, 12
  ;CHECK-NOT: {{.*}} @dfsan_log_binary_or_cmp
  ret i64 %add
  ;CHECK: {{.*}} @dfsan_log_fn_end
}

define i32 @main(i32 %argc, i8** %argv) {
entry:
  ; CHECK: call void @dfsan_log_fn_start
  ; CHECK: tail call void @dfsan_log_argument

  %arrayidx = getelementptr inbounds i8*, i8** %argv, i64 1

  ; CHECK: tail call void @dfsan_log_load
  %0 = load i8*, i8** %arrayidx, align 8

  ; CHECK: tail call void @dfsan_log_return
  %call = tail call i8* @read_bytes(i8* %0)

  %arrayidx1 = getelementptr inbounds i8, i8* %call, i64 16

  ; CHECK: tail call void @dfsan_log_load
  %1 = load i8, i8* %arrayidx1, align 1

  %conv2 = zext i8 %1 to i64

  ; CHECK-NOT: {{.*}} @dfsan_log_cast
  ; CHECK:     store i64 {{.*}}, ptr @__dfsan_arg_id_tls
  ; CHECK:     store i64 0, ptr getelementptr ([100 x i64], ptr @__dfsan_arg_id_tls, i64 0, i64 1)
  %call3 = tail call i64 @getWidth(i64 %conv2, i64 15)

  ; CHECK: tail call void @dfsan_log_return
  ; CHECK: tail call void @dfsan_log_fn_end
  ret i32 0
}
