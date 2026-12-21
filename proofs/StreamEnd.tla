------------------------- MODULE StreamEnd -------------------------
EXTENDS Naturals, Sequences, TLC
VARIABLES history, high, final, reset, closed
Init == /\ history = <<>> /\ high = 0 /\ final = 0 /\ reset = FALSE /\ closed = FALSE
Frames == {"D1","D2","F1","F2","R1","R2"}
Size(f) == IF f \in {"D1","F1","R1"} THEN 1 ELSE 2
End(f) == f \notin {"D1","D2"}
Receive(f) ==
    LET n == Size(f)
        conflict == (final # 0 /\ n > final) \/ (End(f) /\ n < high)
    IN /\ history' = Append(history, f)
       /\ closed' = conflict
       /\ high' = IF conflict \/ n < high THEN high ELSE n
       /\ final' = IF conflict \/ ~End(f) THEN final ELSE n
       /\ reset' = (reset \/ (~conflict /\ f \in {"R1","R2"}))
Next == /\ Len(history) < 2 /\ ~closed /\ \E f \in Frames : Receive(f)
Outcome == IF closed THEN "Close" ELSE IF reset THEN "Reset"
           ELSE IF final # 0 THEN "Finished" ELSE "Open"
Sound == /\ (final = 0 \/ final = high)
         /\ (reset => final # 0)
         /\ (closed => Len(history) = 2)
         /\ (Len(history) = 2 => PrintT(<<history,Outcome,high>>))
====================================================================
