; RUN: opt < %s -passes=dfsan -S | FileCheck %s

target datalayout = "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-i64:64:64-f32:32:32-f64:64:64-v64:64:64-v128:128:128-a0:0:64-s0:64:64-f80:128:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

declare i64 @llvm.smax.i64(i64, i64)

; Test basic smax with two arguments
define i64 @test_smax_basic(i64 %a, i64 %b) {
  ; CHECK-LABEL: @test_smax_basic
  ; CHECK: %[[B_ARG_ID:.*]] = load i64, ptr getelementptr ([100 x i64], ptr @__dfsan_arg_id_tls, i64 0, i64 1)
  ; CHECK: %[[A_ARG_ID:.*]] = load i64, ptr @__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_B:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[B_ARG_ID]], i64 %b, i8 %[[LABEL_B]])
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[UNION:.*]] = or i8 %[[LABEL_A]], %[[LABEL_B]]
  ; CHECK: %[[RESULT:.*]] = call i64 @llvm.smax.i64(i64 %a, i64 %b)
  ; CHECK: tail call void @dfsan_log_binary_or_cmp({{.*}}, i64 %a, i64 %b, i8 %[[UNION]])
  ; CHECK: store i8 %[[UNION]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[RESULT]]
  
  %max = call i64 @llvm.smax.i64(i64 %a, i64 %b)
  ret i64 %max
}

; Test smax with constant operand
define i64 @test_smax_constant(i64 %a) {
  ; CHECK-LABEL: @test_smax_constant
  ; CHECK:     %[[A_ARG_ID:.*]] = load i64, ptr @__dfsan_arg_id_tls
  ; CHECK:     %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK:     tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK:     %[[RESULT:.*]] = call i64 @llvm.smax.i64(i64 %a, i64 100)
  ; CHECK-NOT: tail call void @dfsan_log_binary_or_cmp
  ; CHECK:     store i8 %[[LABEL_A]], {{.*}}@__dfsan_retval_tls
  ; CHECK:     store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK:     ret i64 %[[RESULT]]
  
  %max = call i64 @llvm.smax.i64(i64 %a, i64 100)
  ret i64 %max
}

; Test smax with both constants
define i64 @test_smax_both_constants() {
  ; CHECK-LABEL: @test_smax_both_constants
  ; CHECK-NOT: load i64, ptr @__dfsan_arg_id_tls
  ; CHECK-NOT: tail call void @dfsan_log_argument
  ; CHECK:     %[[RESULT:.*]] = call i64 @llvm.smax.i64(i64 50, i64 75)
  ; CHECK-NOT: tail call void @dfsan_log_binary_or_cmp
  ; CHECK:     store i8 0, ptr @__dfsan_retval_tls
  ; CHECK-NOT: store i64 {{.*}} @dfsan_retval_id_tls
  ; CHECK:     ret i64 %[[RESULT]]
  
  %max = call i64 @llvm.smax.i64(i64 50, i64 75)
  ret i64 %max
}

; Test chained smax operations
define i64 @test_smax_chain(i64 %a, i64 %b, i64 %c) {
  ; CHECK-LABEL: @test_smax_chain
  ; CHECK-DAG: %[[A_ARG_ID:.*]] = load i64, ptr @__dfsan_arg_id_tls
  ; CHECK-DAG: %[[B_ARG_ID:.*]] = load i64, ptr getelementptr ([100 x i64], ptr @__dfsan_arg_id_tls, i64 0, i64 1)
  ; CHECK-DAG: %[[C_ARG_ID:.*]] = load i64, ptr getelementptr ([100 x i64], ptr @__dfsan_arg_id_tls, i64 0, i64 2)
  ; CHECK:     %[[LABEL_C:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK:     tail call void @dfsan_log_argument({{.*}}[[C_ARG_ID]], i64 %c, i8 %[[LABEL_C]])
  ; CHECK:     %[[LABEL_B:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK:     tail call void @dfsan_log_argument({{.*}}[[B_ARG_ID]], i64 %b, i8 %[[LABEL_B]])
  ; CHECK:     %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK:     tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK:     %[[UNION1:.*]] = or i8 %[[LABEL_A]], %[[LABEL_B]]
  ; CHECK:     %[[MAX1:.*]] = call i64 @llvm.smax.i64(i64 %a, i64 %b)
  ; CHECK:     tail call void @dfsan_log_binary_or_cmp({{.*}}, i64 %a, i64 %b, i8 %[[UNION1]])
  ; CHECK:     %[[UNION2:.*]] = or i8 %[[UNION1]], %[[LABEL_C]]
  ; CHECK:     %[[MAX2:.*]] = call i64 @llvm.smax.i64(i64 %[[MAX1]], i64 %c)
  ; CHECK:     tail call void @dfsan_log_binary_or_cmp({{.*}}, i64 %[[MAX1]], i64 %c, i8 %[[UNION2]])
  ; CHECK:     store i8 %[[UNION2]], {{.*}}@__dfsan_retval_tls
  ; CHECK:     store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK:     ret i64 %[[MAX2]]
  
  %max1 = call i64 @llvm.smax.i64(i64 %a, i64 %b)
  %max2 = call i64 @llvm.smax.i64(i64 %max1, i64 %c)
  ret i64 %max2
}

; Test smax with same operand (idempotent)
define i64 @test_smax_same_operand(i64 %a) {
  ; CHECK-LABEL: @test_smax_same_operand
  ; CHECK:     %[[A_ARG_ID:.*]] = load i64, ptr @__dfsan_arg_id_tls
  ; CHECK:     %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK:     tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK-NOT: or i8
  ; CHECK:     %[[RESULT:.*]] = call i64 @llvm.smax.i64(i64 %a, i64 %a)
  ; CHECK-NOT: tail call void @dfsan_log_binary_or_cmp
  ; CHECK:     store i8 %[[LABEL_A]], {{.*}}@__dfsan_retval_tls
  ; CHECK:     store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK:     ret i64 %[[RESULT]]
  
  %max = call i64 @llvm.smax.i64(i64 %a, i64 %a)
  ret i64 %max
}
