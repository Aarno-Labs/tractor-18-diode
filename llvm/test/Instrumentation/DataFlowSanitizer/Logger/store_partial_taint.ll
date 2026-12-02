; Test that we generate the right IR when the compiler generates a load-store
; chain:
; - When we see the load we compute the combined shadow for all the bytes
; being loaded and we load a vector with the shadow for each individual byte.
; - When we see the store, we see that its operand is a load and we write
; out the individual taint to each destination byte instead of the
; combined one.
; We disable combining pointer labels on load and store since that's
; not supported for the fix for this optimization at the moment.
; RUN: opt < %s -passes=dfsan -dfsan-combine-pointer-labels-on-load=false -dfsan-combine-pointer-labels-on-store=false -dfsan-disable-symbolic-logging -S | FileCheck %s

target datalayout = "e-m:e-i64:64-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

define void @do_copy(i64* %a, i64* %b) {
  ; CHECK:      [[l_ptr_to_int:%[0-9]+]] = ptrtoint ptr %a
  ; CHECK-NEXT: [[l_xor:%[0-9]+]] = xor i64 [[l_ptr_to_int]]
  ; CHECK-NEXT: [[l_shadow_addr:%[0-9]+]] = inttoptr i64 [[l_xor]] to ptr
  ; CHECK:      [[l_shadow_trunc:%[0-9]+]] = trunc i64 {{.*}} to i8

  ; CHECK:      [[s_ptr_to_int:%[0-9]+]] = ptrtoint ptr %b
  ; CHECK-NEXT: [[s_xor:%[0-9]+]] = xor i64 [[s_ptr_to_int]]
  ; CHECK-NEXT: [[s_shadow_addr:%[0-9]+]] = inttoptr i64 [[s_xor]] to ptr

  ; CHECK:      [[l_shadow_val:%[0-9]+]] = insertelement <8 x i8> {{.*}}, i8 [[l_shadow_trunc]], i32 7
  ; CHECK-NEXT: [[s_shadow_vect:%[0-9]+]] = getelementptr <8 x i8>, ptr [[s_shadow_addr]], i32 0
  ; CHECK-NEXT: store <8 x i8> [[l_shadow_val]], ptr [[s_shadow_vect]]

  %1 = load i64, i64* %a, align 4
  store i64 %1, i64* %b, align 4
  ret void
}
