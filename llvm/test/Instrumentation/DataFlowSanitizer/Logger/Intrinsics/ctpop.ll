; RUN: opt < %s -passes=dfsan -S | FileCheck %s

target datalayout = "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-i64:64:64-f32:32:32-f64:64:64-v64:64:64-v128:128:128-a0:0:64-s0:64:64-f80:128:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

declare i64 @llvm.ctpop.i64(i64)

; Test basic ctpop with one argument
define i64 @test_ctpop_basic(i64 %a) {
  ; CHECK-LABEL: @test_ctpop_basic
  ; CHECK: %[[A_ARG_ID:.*]] = load{{.*}}@__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[RESULT:.*]] = call i64 @llvm.ctpop.i64(i64 %a)
  ; CHECK: store i8 %[[LABEL_A]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[RESULT]]
  
  %result = call i64 @llvm.ctpop.i64(i64 %a)
  ret i64 %result
}

; Test ctpop on a constant
define i64 @test_ctpop_constant() {
  ; CHECK-LABEL: @test_ctpop_constant
  ; CHECK-NOT: load i64, ptr @__dfsan_arg_id_tls
  ; CHECK-NOT: tail call void @dfsan_log_argument
  ; CHECK:     %[[RESULT:.*]] = call i64 @llvm.ctpop.i64(i64 255)
  ; CHECK:     store i8 0, {{.*}}@__dfsan_retval_tls
  ; CHECK-NOT: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK:     ret i64 %[[RESULT]]
  
  %result = call i64 @llvm.ctpop.i64(i64 255)
  ret i64 %result
}

; Test ctpop in a chain of operations
define i64 @test_ctpop_chain(i64 %a, i64 %b) {
  ; CHECK-LABEL: @test_ctpop_chain
  ; CHECK: %[[B_ARG_ID:.*]] = load i64, ptr getelementptr ([100 x i64], ptr @__dfsan_arg_id_tls, i64 0, i64 1)
  ; CHECK: %[[A_ARG_ID:.*]] = load i64, ptr @__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_B:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[B_ARG_ID]], i64 %b, i8 %[[LABEL_B]])
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[UNION:.*]] = or i8 %[[LABEL_A]], %[[LABEL_B]]
  ; CHECK: %[[XOR:.*]] = xor i64 %a, %b
  ; CHECK: %[[POP:.*]] = call i64 @llvm.ctpop.i64(i64 %[[XOR]])
  ; CHECK: %[[ADD:.*]] = add i64 %[[POP]], 1
  ; CHECK: store i8 %[[UNION]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[ADD]]
  
  %xor_val = xor i64 %a, %b
  %pop = call i64 @llvm.ctpop.i64(i64 %xor_val)
  %result = add i64 %pop, 1
  ret i64 %result
}

; Test multiple ctpop calls
define i64 @test_ctpop_multiple(i64 %a, i64 %b) {
  ; CHECK-LABEL: @test_ctpop_multiple
  ; CHECK: %[[B_ARG_ID:.*]] = load i64, ptr getelementptr ([100 x i64], ptr @__dfsan_arg_id_tls, i64 0, i64 1)
  ; CHECK: %[[A_ARG_ID:.*]] = load i64, ptr @__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_B:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[B_ARG_ID]], i64 %b, i8 %[[LABEL_B]])
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[POP_A:.*]] = call i64 @llvm.ctpop.i64(i64 %a)
  ; CHECK: %[[POP_B:.*]] = call i64 @llvm.ctpop.i64(i64 %b)
  ; CHECK: %[[UNION:.*]] = or i8 %[[LABEL_A]], %[[LABEL_B]]
  ; CHECK: %[[ADD:.*]] = add i64 %[[POP_A]], %[[POP_B]]
  ; CHECK: store i8 %[[UNION]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[ADD]]
  
  %pop_a = call i64 @llvm.ctpop.i64(i64 %a)
  %pop_b = call i64 @llvm.ctpop.i64(i64 %b)
  %result = add i64 %pop_a, %pop_b
  ret i64 %result
}

; Test ctpop for parity check pattern
define i1 @test_ctpop_parity(i64 %a) {
  ; CHECK-LABEL: @test_ctpop_parity
  ; CHECK: %[[A_ARG_ID:.*]] = load{{.*}}@__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[POP:.*]] = call i64 @llvm.ctpop.i64(i64 %a)
  ; CHECK: %[[TRUNC:.*]] = trunc i64 %[[POP]] to i1
  ; CHECK: store i8 %[[LABEL_A]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i1 %[[TRUNC]]
  
  %pop = call i64 @llvm.ctpop.i64(i64 %a)
  %parity = trunc i64 %pop to i1
  ret i1 %parity
}

; Test ctpop with shift (checking specific bit range)
define i64 @test_ctpop_shift(i64 %a) {
  ; CHECK-LABEL: @test_ctpop_shift
  ; CHECK: %[[A_ARG_ID:.*]] = load{{.*}}@__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[SHL:.*]] = shl i64 %a, 32
  ; CHECK: %[[SHR:.*]] = lshr i64 %[[SHL]], 32
  ; CHECK: %[[POP:.*]] = call i64 @llvm.ctpop.i64(i64 %[[SHR]])
  ; CHECK: store i8 %[[LABEL_A]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[POP]]
  
  %shl = shl i64 %a, 32
  %shr = lshr i64 %shl, 32
  %result = call i64 @llvm.ctpop.i64(i64 %shr)
  ret i64 %result
}

; Test ctpop with negation (counting zeros via NOT)
define i64 @test_ctpop_not(i64 %a) {
  ; CHECK-LABEL: @test_ctpop_not
  ; CHECK: %[[A_ARG_ID:.*]] = load{{.*}}@__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[NOT:.*]] = xor i64 %a, -1
  ; CHECK: %[[POP:.*]] = call i64 @llvm.ctpop.i64(i64 %[[NOT]])
  ; CHECK: store i8 %[[LABEL_A]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[POP]]
  
  %not_val = xor i64 %a, -1
  %result = call i64 @llvm.ctpop.i64(i64 %not_val)
  ret i64 %result
}
