; Test logging GEP instructions

; RUN: opt < %s -passes=dfsan -S -dfsan-propagate-unsupported-taint | FileCheck %s
; RUN: opt < %s -passes=dfsan -S | FileCheck %s

target datalayout = "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-i64:64:64-f32:32:32-f64:64:64-v64:64:64-v128:128:128-a0:0:64-s0:64:64-f80:128:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

%struct.a_struct_type = type { i8, i32 }

; Do GEP on a struct. Since all the offsets are constant no logging happens
define void @struct_gep(%struct.a_struct_type* %st_in) {

  ; Should only create local array for GEP info if we're logging something
  ; CHECK-NOT: %__dfsan_gepIdxsArray = alloca [64 x %struct.GepVarInfo]

  %first = getelementptr inbounds %struct.a_struct_type, %struct.a_struct_type* %st_in, i64 0, i32 0
  ; CHECK-NOT: tail call void @dfsan_log_gep({{.*}})
  ret void
}

; Do GEP on an array. Logging function is called.
define void @array_gep(i32* %a, i64 %idx) {
  ; CHECK-LABEL: @array_gep.dfsan

  ; CHECK-DAG: %[[ARRAY_ID:.*]] = load i64, ptr @__dfsan_arg_id_tls
  ; CHECK-DAG: %[[IDX_ID:.*]] = load i64, ptr getelementptr ([100 x i64], ptr @__dfsan_arg_id_tls, i64 0, i64 1)

  ; CHECK: %__dfsan_gepIdxsArray = alloca [64 x i64], i32 64

  %arrayidx = getelementptr inbounds i32, i32* %a, i64 %idx
  ; CHECK:      %[[PTR_ADDR:.*]] = ptrtoint ptr %a to i64
  ; CHECK-NEXT: %[[GEP_VALUE_PTR0:.*]] = getelementptr [64 x i64], ptr %__dfsan_gepIdxsArray, i32 0, i32 0
  ; CHECK-NEXT: store i64 %[[PTR_ADDR]], ptr %[[GEP_VALUE_PTR0]]
  ; CHECK-NEXT: %[[GEP_VALUE_PTR1:.*]] = getelementptr [64 x i64], ptr %__dfsan_gepIdxsArray, i32 0, i32 1
  ; CHECK-NEXT: store i64 %idx, ptr %[[GEP_VALUE_PTR1]]
  ; CHECK-NEXT: tail call void @dfsan_log_gep(i64 {{.*}}, ptr %[[GEP_VALUE_PTR0]], i32 2, i8 {{.*}})
  ; CHECK-NEXT: tail call void @dfsan_log_fn_end
    ret void
}

define void @two_geps(i32* %a, i64 %idx1, i64 %idx2) {
  ; CHECK-LABEL: @two_geps.dfsan

  ; CHECK-DAG: %[[ARRAY_ID:.*]] = load i64, ptr @__dfsan_arg_id_tls
  ; CHECK-DAG: %[[IDX1_ID:.*]] = load i64, ptr getelementptr ([100 x i64], ptr @__dfsan_arg_id_tls, i64 0, i64 1)
  ; CHECK-DAG: %[[IDX2_ID:.*]] = load i64, ptr getelementptr ([100 x i64], ptr @__dfsan_arg_id_tls, i64 0, i64 2)

  ; There should be only one array used to log all GEPs
  ; CHECK: %__dfsan_gepIdxsArray = alloca [64 x i64], i32 64

  %arrayidx1 = getelementptr inbounds i32, i32* %a, i64 %idx1
  ; CHECK:      %[[PTR_ADDR:.*]] = ptrtoint ptr %a to i64
  ; CHECK-NEXT: %[[GEP_VALUE_PTR0:.*]] = getelementptr [64 x i64], ptr %__dfsan_gepIdxsArray, i32 0, i32 0
  ; CHECK-NEXT: store i64 %[[PTR_ADDR]], ptr %[[GEP_VALUE_PTR0]]
  ; CHECK-NEXT: %[[GEP_VALUE_PTR1:.*]] = getelementptr [64 x i64], ptr %__dfsan_gepIdxsArray, i32 0, i32 1
  ; CHECK-NEXT: store i64 %idx1, ptr %[[GEP_VALUE_PTR1]]
  ; CHECK-NEXT: tail call void @dfsan_log_gep(i64 {{.*}}, ptr %[[GEP_VALUE_PTR0]], i32 2, i8 {{.*}})

  %arrayidx2 = getelementptr inbounds i32, i32* %a, i64 %idx2
  ; CHECK: %[[PTR_ADDR:.*]] = ptrtoint ptr %a to i64
  ; CHECK-NEXT: %[[GEP_VALUE_PTR0:.*]] = getelementptr [64 x i64], ptr %__dfsan_gepIdxsArray, i32 0, i32 0
  ; CHECK-NEXT: store i64 %[[PTR_ADDR]], ptr %[[GEP_VALUE_PTR0]]
  ; CHECK-NEXT: %[[GEP_VALUE_PTR1:.*]] = getelementptr [64 x i64], ptr %__dfsan_gepIdxsArray, i32 0, i32 1
  ; CHECK-NEXT: store i64 %idx2, ptr %[[GEP_VALUE_PTR1]]
  ; CHECK-NEXT: tail call void @dfsan_log_gep(i64 {{.*}}, ptr %[[GEP_VALUE_PTR0]], i32 2, i8 {{.*}})
  ret void
}

; Do GEP on array of structs. We access the second member in the struct at
; the passed index.
define void @struct_array_gep(%struct.a_struct_type* %st_in, i64 %idx) {
  ; CHECK-LABEL: @struct_array_gep.dfsan

  ; CHECK-DAG: %[[ARRAY_ID:.*]] = load i64, ptr @__dfsan_arg_id_tls
  ; CHECK-DAG: %[[IDX1_ID:.*]] = load i64, ptr getelementptr ([100 x i64], ptr @__dfsan_arg_id_tls, i64 0, i64 1)

  ; CHECK: %[[PTR_ADDR:.*]] = ptrtoint ptr %st_in to i64
  ; CHECK: %__dfsan_gepIdxsArray = alloca [64 x i64], i32 64
  ; CHECK: tail call void @dfsan_log_argument
  ; CHECK: tail call void @dfsan_log_argument

  %second = getelementptr inbounds %struct.a_struct_type, %struct.a_struct_type* %st_in, i64 %idx, i32 1

  ; CHECK:      %[[PTR_ADDR:.*]] = ptrtoint ptr %st_in to i64
  ; CHECK-NEXT: %[[GEP_VALUE_PTR0:.*]] = getelementptr [64 x i64], ptr %__dfsan_gepIdxsArray, i32 0, i32 0
  ; CHECK-NEXT: store i64 %[[PTR_ADDR]], ptr %[[GEP_VALUE_PTR0]]
  ; CHECK-NEXT: %[[GEP_VALUE_PTR1:.*]] = getelementptr [64 x i64], ptr %__dfsan_gepIdxsArray, i32 0, i32 1
  ; CHECK-NEXT: store i64 %idx, ptr %[[GEP_VALUE_PTR1]]
  ; CHECK-NEXT: tail call void @dfsan_log_gep(i64 {{.*}}, ptr %[[GEP_VALUE_PTR0]], i32 2, i8 {{.*}})
  ret void
}

; Do two GEPs in a row, the first one is constant, the second one isn't. Unless
; -dfsan-log-constant-geps is passed, the first one shouldn't be logged.
define void @gep_chain(i32* %a, i64 %idx) {
  %constidx = getelementptr inbounds i32, i32* %a, i64 1
  ; CHECK-NOT: tail call void @dfsan_log_gep
  %arrayidx = getelementptr inbounds i32, i32* %constidx, i64 %idx
  ; CHECK-DAG: tail call void @dfsan_log_gep
  ret void
}
