; RUN: opt < %s -passes=dfsan -S | FileCheck %s

target datalayout = "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-i64:64:64-f32:32:32-f64:64:64-v64:64:64-v128:128:128-a0:0:64-s0:64:64-f80:128:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

declare i64 @llvm.bswap.i64(i64)

; Test basic bswap with one argument
define i64 @test_bswap_basic(i64 %a) {
  ; CHECK-LABEL: @test_bswap_basic
  ; CHECK: %[[A_ARG_ID:.*]] = load{{.*}}@__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[RESULT:.*]] = call i64 @llvm.bswap.i64(i64 %a)
  ; CHECK: store i8 %[[LABEL_A]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[RESULT]]
  
  %result = call i64 @llvm.bswap.i64(i64 %a)
  ret i64 %result
}

; Test bswap on a constant
define i64 @test_bswap_constant() {
  ; CHECK-LABEL: @test_bswap_constant
  ; CHECK-NOT: load i64, ptr @__dfsan_arg_id_tls
  ; CHECK-NOT: tail call void @dfsan_log_argument
  ; CHECK:     %[[RESULT:.*]] = call i64 @llvm.bswap.i64(i64 72623859790382856)
  ; CHECK:     store i8 0, {{.*}}@__dfsan_retval_tls
  ; CHECK-NOT: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK:     ret i64 %[[RESULT]]
  
  %result = call i64 @llvm.bswap.i64(i64 72623859790382856)
  ret i64 %result
}

; Test bswap in a chain of operations
define i64 @test_bswap_chain(i64 %a, i64 %b) {
  ; CHECK-LABEL: @test_bswap_chain
  ; CHECK: %[[B_ARG_ID:.*]] = load i64, ptr getelementptr ([100 x i64], ptr @__dfsan_arg_id_tls, i64 0, i64 1)
  ; CHECK: %[[A_ARG_ID:.*]] = load i64, ptr @__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_B:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[B_ARG_ID]], i64 %b, i8 %[[LABEL_B]])
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[UNION:.*]] = or i8 %[[LABEL_A]], %[[LABEL_B]]
  ; CHECK: %[[ADD:.*]] = add i64 %a, %b
  ; CHECK: %[[SWAP:.*]] = call i64 @llvm.bswap.i64(i64 %[[ADD]])
  ; CHECK: %[[MUL:.*]] = mul i64 %[[SWAP]], 2
  ; CHECK: store i8 %[[UNION]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[MUL]]
  
  %add = add i64 %a, %b
  %swap = call i64 @llvm.bswap.i64(i64 %add)
  %result = mul i64 %swap, 2
  ret i64 %result
}

; Test double bswap (should return original)
define i64 @test_bswap_double(i64 %a) {
  ; CHECK-LABEL: @test_bswap_double
  ; CHECK: %[[A_ARG_ID:.*]] = load{{.*}}@__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[SWAP1:.*]] = call i64 @llvm.bswap.i64(i64 %a)
  ; CHECK: %[[SWAP2:.*]] = call i64 @llvm.bswap.i64(i64 %[[SWAP1]])
  ; CHECK: store i8 %[[LABEL_A]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[SWAP2]]
  
  %swap1 = call i64 @llvm.bswap.i64(i64 %a)
  %swap2 = call i64 @llvm.bswap.i64(i64 %swap1)
  ret i64 %swap2
}

; Test bswap with OR
define i64 @test_bswap_or(i64 %a, i64 %b) {
  ; CHECK-LABEL: @test_bswap_or
  ; CHECK: %[[B_ARG_ID:.*]] = load i64, ptr getelementptr ([100 x i64], ptr @__dfsan_arg_id_tls, i64 0, i64 1)
  ; CHECK: %[[A_ARG_ID:.*]] = load i64, ptr @__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_B:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[B_ARG_ID]], i64 %b, i8 %[[LABEL_B]])
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[SWAP_A:.*]] = call i64 @llvm.bswap.i64(i64 %a)
  ; CHECK: %[[SWAP_B:.*]] = call i64 @llvm.bswap.i64(i64 %b)
  ; CHECK: %[[UNION:.*]] = or i8 %[[LABEL_A]], %[[LABEL_B]]
  ; CHECK: %[[OR:.*]] = or i64 %[[SWAP_A]], %[[SWAP_B]]
  ; CHECK: store i8 %[[UNION]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[OR]]
  
  %swap_a = call i64 @llvm.bswap.i64(i64 %a)
  %swap_b = call i64 @llvm.bswap.i64(i64 %b)
  %result = or i64 %swap_a, %swap_b
  ret i64 %result
}

; Test bswap in comparing byte-swapped values
define i64 @test_bswap_compare_swapped(i64 %a, i64 %b) {
  ; CHECK-LABEL: @test_bswap_compare_swapped
  ; CHECK: %[[B_ARG_ID:.*]] = load i64, ptr getelementptr ([100 x i64], ptr @__dfsan_arg_id_tls, i64 0, i64 1)
  ; CHECK: %[[A_ARG_ID:.*]] = load i64, ptr @__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_B:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[B_ARG_ID]], i64 %b, i8 %[[LABEL_B]])
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[SWAP_A:.*]] = call i64 @llvm.bswap.i64(i64 %a)
  ; CHECK: %[[SWAP_B:.*]] = call i64 @llvm.bswap.i64(i64 %b)
  ; CHECK: %[[UNION:.*]] = or i8 %[[LABEL_A]], %[[LABEL_B]]
  ; CHECK: %[[CMP:.*]] = icmp eq i64 %[[SWAP_A]], %[[SWAP_B]]
  ; CHECK: %[[EXT:.*]] = zext i1 %[[CMP]] to i64
  ; CHECK: store i8 %[[UNION]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[EXT]]
  
  %swap_a = call i64 @llvm.bswap.i64(i64 %a)
  %swap_b = call i64 @llvm.bswap.i64(i64 %b)
  %cmp = icmp eq i64 %swap_a, %swap_b
  %result = zext i1 %cmp to i64
  ret i64 %result
}
