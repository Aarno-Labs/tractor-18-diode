; RUN: opt < %s -passes=dfsan -S | FileCheck %s

target datalayout = "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-i64:64:64-f32:32:32-f64:64:64-v64:64:64-v128:128:128-a0:0:64-s0:64:64-f80:128:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

declare i64 @llvm.bitreverse.i64(i64)

; Test basic bitreverse with one argument
define i64 @test_bitreverse_basic(i64 %a) {
  ; CHECK-LABEL: @test_bitreverse_basic
  ; CHECK: %[[A_ARG_ID:.*]] = load{{.*}}@__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[RESULT:.*]] = call i64 @llvm.bitreverse.i64(i64 %a)
  ; CHECK: store i8 %[[LABEL_A]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[RESULT]]
  
  %result = call i64 @llvm.bitreverse.i64(i64 %a)
  ret i64 %result
}

; Test bitreverse on a constant
define i64 @test_bitreverse_constant() {
  ; CHECK-LABEL: @test_bitreverse_constant
  ; CHECK-NOT: load i64, ptr @__dfsan_arg_id_tls
  ; CHECK-NOT: tail call void @dfsan_log_argument
  ; CHECK:     %[[RESULT:.*]] = call i64 @llvm.bitreverse.i64(i64 42)
  ; CHECK:     store i8 0, {{.*}}@__dfsan_retval_tls
  ; CHECK-NOT: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK:     ret i64 %[[RESULT]]
  
  %result = call i64 @llvm.bitreverse.i64(i64 42)
  ret i64 %result
}

; Test bitreverse in a chain of operations
define i64 @test_bitreverse_chain(i64 %a, i64 %b) {
  ; CHECK-LABEL: @test_bitreverse_chain
  ; CHECK: %[[B_ARG_ID:.*]] = load i64, ptr getelementptr ([100 x i64], ptr @__dfsan_arg_id_tls, i64 0, i64 1)
  ; CHECK: %[[A_ARG_ID:.*]] = load i64, ptr @__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_B:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[B_ARG_ID]], i64 %b, i8 %[[LABEL_B]])
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[UNION:.*]] = or i8 %[[LABEL_A]], %[[LABEL_B]]
  ; CHECK: %[[OR:.*]] = or i64 %a, %b
  ; CHECK: %[[REV:.*]] = call i64 @llvm.bitreverse.i64(i64 %[[OR]])
  ; CHECK: %[[AND:.*]] = and i64 %[[REV]], 255
  ; CHECK: store i8 %[[UNION]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[AND]]
  
  %or_val = or i64 %a, %b
  %rev = call i64 @llvm.bitreverse.i64(i64 %or_val)
  %result = and i64 %rev, 255
  ret i64 %result
}

; Test double bitreverse (should return original)
define i64 @test_bitreverse_double(i64 %a) {
  ; CHECK-LABEL: @test_bitreverse_double
  ; CHECK: %[[A_ARG_ID:.*]] = load i64, ptr @__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[REV1:.*]] = call i64 @llvm.bitreverse.i64(i64 %a)
  ; CHECK: %[[REV2:.*]] = call i64 @llvm.bitreverse.i64(i64 %[[REV1]])
  ; CHECK: store i8 %[[LABEL_A]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[REV2]]
  
  %rev1 = call i64 @llvm.bitreverse.i64(i64 %a)
  %rev2 = call i64 @llvm.bitreverse.i64(i64 %rev1)
  ret i64 %rev2
}

; Test bitreverse with XOR
define i64 @test_bitreverse_xor(i64 %a, i64 %b) {
  ; CHECK-LABEL: @test_bitreverse_xor
  ; CHECK: %[[B_ARG_ID:.*]] = load i64, ptr getelementptr ([100 x i64], ptr @__dfsan_arg_id_tls, i64 0, i64 1)
  ; CHECK: %[[A_ARG_ID:.*]] = load i64, ptr @__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_B:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[B_ARG_ID]], i64 %b, i8 %[[LABEL_B]])
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[REV_A:.*]] = call i64 @llvm.bitreverse.i64(i64 %a)
  ; CHECK: %[[REV_B:.*]] = call i64 @llvm.bitreverse.i64(i64 %b)
  ; CHECK: %[[UNION:.*]] = or i8 %[[LABEL_A]], %[[LABEL_B]]
  ; CHECK: %[[XOR:.*]] = xor i64 %[[REV_A]], %[[REV_B]]
  ; CHECK: tail call void @dfsan_log_binary_or_cmp({{.*}}, i64 %[[REV_A]], i64 %[[REV_B]], i8 %[[UNION]])
  ; CHECK: store i8 %[[UNION]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[XOR]]
  
  %rev_a = call i64 @llvm.bitreverse.i64(i64 %a)
  %rev_b = call i64 @llvm.bitreverse.i64(i64 %b)
  %result = xor i64 %rev_a, %rev_b
  ret i64 %result
}

; Test bitreverse with shift
define i64 @test_bitreverse_shift(i64 %a) {
  ; CHECK-LABEL: @test_bitreverse_shift
  ; CHECK: %[[A_ARG_ID:.*]] = load{{.*}}@__dfsan_arg_id_tls
  ; CHECK: %[[LABEL_A:.*]] = load{{.*}}@__dfsan_arg_tls
  ; CHECK: tail call void @dfsan_log_argument({{.*}}[[A_ARG_ID]], i64 %a, i8 %[[LABEL_A]])
  ; CHECK: %[[SHL:.*]] = shl i64 %a, 8
  ; CHECK: %[[REV:.*]] = call i64 @llvm.bitreverse.i64(i64 %[[SHL]])
  ; CHECK: %[[SHR:.*]] = lshr i64 %[[REV]], 8
  ; CHECK: store i8 %[[LABEL_A]], {{.*}}@__dfsan_retval_tls
  ; CHECK: store i64 {{.*}} @__dfsan_retval_id_tls
  ; CHECK: ret i64 %[[SHR]]
  
  %shl = shl i64 %a, 8
  %rev = call i64 @llvm.bitreverse.i64(i64 %shl)
  %result = lshr i64 %rev, 8
  ret i64 %result
}
