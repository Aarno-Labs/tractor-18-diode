; Test propagate-unsupported-taint vs not
; RUN: opt < %s -passes=dfsan -S | FileCheck %s --check-prefix=NO_PROP
; RUN: opt < %s -passes=dfsan -S -dfsan-propagate-unsupported-taint | FileCheck %s --check-prefix=PROP

target datalayout = "e-m:e-i64:64-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

define i32 @addWithFloat(float) {
  ; CHECK-LABEL: addWithFloat
  %2 = fptosi float %0 to i32
  %3 = add nsw i32 %2, 10
  ; NO_PROP: store i8 0, ptr @__dfsan_retval_tls
  ; PROP:    store i8 %{{[0-9]+}}, ptr @__dfsan_retval_tls
  ret i32 %3
}

define void @vectorOp(i64*) {
  ; CHECK-LABEL: vectorOp
  %2 = insertelement <2 x i64*> undef, i64* %0, i32 0
  %3 = shufflevector <2 x i64*> %2, <2 x i64*> undef, <2 x i32> zeroinitializer
  %4 = getelementptr i64, <2 x i64*> %3, <2 x i64> <i64 8, i64 9>
  %5 = ptrtoint <2 x i64*> %4 to <2 x i64>
  %6 = bitcast i64* %0 to <2 x i64>*
  store <2 x i64> %5, <2 x i64>* %6, align 8
  ; NO_PROP: tail call void @dfsan_log_store(i64 {{[0-9]+}}, i64 %{{[0-9]+}}, i8 0
  ; PROP:    tail call void @dfsan_log_store(i64 {{[0-9]+}}, i64 %{{[0-9]+}}, i8 %
  ret void
}
