; RUN: opt < %s -passes=dfsan -S | FileCheck %s

target datalayout = "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-i64:64:64-f32:32:32-f64:64:64-v64:64:64-v128:128:128-a0:0:64-s0:64:64-f80:128:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

declare i64 @llvm.abs.i64(i64, i1 immarg)

; Test basic abs with is_int_min_poison = false
define i64 @test_abs_basic(i64 %a) {
  ; CHECK-LABEL: @test_abs_basic
  ; CHECK: %[[A_ARG_ID:.*]] = load{{.*}}@__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[RESULT:.*]] = call i64 @llvm.abs.i64(i64 %a, i1 false)
  ; CHECK: store i8 %[[LABEL_A]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[RESULT]]
  
  %result = call i64 @llvm.abs.i64(i64 %a, i1 false)
  ret i64 %result
}

; Test abs with is_int_min_poison = true
define i64 @test_abs_poison(i64 %a) {
  ; CHECK-LABEL: @test_abs_poison
  ; CHECK: %[[A_ARG_ID:.*]] = load{{.*}}@__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[RESULT:.*]] = call i64 @llvm.abs.i64(i64 %a, i1 true)
  ; CHECK: store i8 %[[LABEL_A]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[RESULT]]
  
  %result = call i64 @llvm.abs.i64(i64 %a, i1 true)
  ret i64 %result
}

; Test abs on a constant
define i64 @test_abs_constant() {
  ; CHECK-LABEL: @test_abs_constant
  ; CHECK-NOT: load i64, ptr @__dfsan_arg_id_tls
  ; CHECK-NOT: tail call void @dfsan_log_argument
  ; CHECK:     %[[RESULT:.*]] = call i64 @llvm.abs.i64(i64 -42, i1 false)
  ; CHECK:     store i8 0, {{.*}}@__dfsan_retval_tls
  ; CHECK-NOT: store i64 {{.*}} @dfsan_retval_id_tls
  ; CHECK:     ret i64 %[[RESULT]]
  
  %result = call i64 @llvm.abs.i64(i64 -42, i1 false)
  ret i64 %result
}

; Test abs in a chain of operations
define i64 @test_abs_chain(i64 %a, i64 %b) {
  ; CHECK-LABEL: @test_abs_chain
  ; CHECK-DAG: %[[A_ARG_ID:.*]] = load i64, ptr @__dfsan_arg_id_tls
  ; CHECK-DAG: %[[B_ARG_ID:.*]] = load i64, ptr getelementptr ([100 x i64], ptr @__dfsan_arg_id_tls, i64 0, i64 1)
  ; CHECK:     %[[LABEL_B:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK:     tail call void @dfsan_log_argument({{.*}}[[B_ARG_ID]], i64 %b, i8 %[[LABEL_B]])
  ; CHECK:     %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK:     tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK:     %[[UNION:.*]] = or i8 %[[LABEL_A]], %[[LABEL_B]]
  ; CHECK:     %[[SUM:.*]] = add i64 %a, %b
  ; CHECK:     tail call void @dfsan_log_binary_or_cmp({{.*}}, i64 %a, i64 %b, i8 %[[UNION]])
  ; CHECK:     %[[ABS_SUM:.*]] = call i64 @llvm.abs.i64(i64 %[[SUM]], i1 false)
  ; CHECK:     %[[RESULT:.*]] = mul i64 %[[ABS_SUM]], 2
  ; CHECK:     store i8 %[[UNION]], {{.*}}@__dfsan_retval_tls
  ; CHECK:     store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK:     ret i64 %[[RESULT]]
  
  %sum = add i64 %a, %b
  %abs_sum = call i64 @llvm.abs.i64(i64 %sum, i1 false)
  %result = mul i64 %abs_sum, 2
  ret i64 %result
}

; Test multiple abs calls
define i64 @test_abs_multiple(i64 %a, i64 %b) {
  ; CHECK-LABEL: @test_abs_multiple
  ; CHECK-DAG: %[[A_ARG_ID:.*]] = load i64, ptr @__dfsan_arg_id_tls
  ; CHECK-DAG: %[[B_ARG_ID:.*]] = load i64, ptr getelementptr ([100 x i64], ptr @__dfsan_arg_id_tls, i64 0, i64 1)
  ; CHECK:     %[[LABEL_B:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK:     tail call void @dfsan_log_argument({{.*}}[[B_ARG_ID]], i64 %b, i8 %[[LABEL_B]])
  ; CHECK:     %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK:     tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK:     %[[ABS_A:.*]] = call i64 @llvm.abs.i64(i64 %a, i1 false)
  ; CHECK:     %[[ABS_B:.*]] = call i64 @llvm.abs.i64(i64 %b, i1 true)
  ; CHECK:     %[[UNION:.*]] = or i8 %[[LABEL_A]], %[[LABEL_B]]
  ; CHECK:     %[[RESULT:.*]] = add i64 %[[ABS_A]], %[[ABS_B]]
  ; CHECK:     tail call void @dfsan_log_binary_or_cmp({{.*}}, i64 %[[ABS_A]], i64 %[[ABS_B]], i8 %[[UNION]])
  ; CHECK:     store i8 %[[UNION]], {{.*}}@__dfsan_retval_tls
  ; CHECK:     store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK:     ret i64 %[[RESULT]]
  
  %abs_a = call i64 @llvm.abs.i64(i64 %a, i1 false)
  %abs_b = call i64 @llvm.abs.i64(i64 %b, i1 true)
  %result = add i64 %abs_a, %abs_b
  ret i64 %result
}
