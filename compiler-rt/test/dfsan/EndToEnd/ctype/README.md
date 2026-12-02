Note for future LLVM upgrade migrations:

We identify <ctype> functions based on the following (example) pattern:

%call = tail call ptr @__ctype_b_loc() #6
%0 = load ptr, ptr %call, align 8, !tbaa !8
%idxprom = sext i8 %c to i64
%arrayidx = getelementptr inbounds i16, ptr %0, i64 %idxprom
%1 = load i16, ptr %arrayidx, align 2, !tbaa !10
%2 = and i16 %1, 9216

Essentially, the <ctype> functions are macros that expand and index into an untainted table. We modify the original sanitizer to try and detect the ctype macro pattern when it sees an `and` instruction. If so, we propogate the shadow forward to the result of the `and`.

On the logger side, we try to find the same pattern and insert a call to log a CTYPE message if it fits.
