---------------------------- MODULE StreamTurns ----------------------------
\* One continuously eligible stream against equal priorities, between complete
\* turns. Include blocked streams with older turns. A partial credit grant does
\* not complete a turn. A new regular admission joins behind the target.
EXTENDS Naturals
CONSTANT Others
VARIABLES regular, early, available, skipped, sent
vars == <<regular, early, available, skipped, sent>>

Init == /\ regular \in 0..Others /\ early \in 0..(Others - regular)
        /\ available \in BOOLEAN /\ skipped = 0 /\ sent = FALSE

Enter == /\ available /\ regular + early < Others
         /\ early' = early + 1 /\ available' = FALSE
         /\ UNCHANGED <<regular, skipped, sent>>

Serve == /\ skipped' = skipped + 1 /\ UNCHANGED sent
         /\ \/ /\ early > 0 /\ early' = early - 1
               /\ UNCHANGED <<regular, available>>
            \/ /\ regular > 0 /\ regular' = regular - 1
               /\ available' = TRUE /\ UNCHANGED early

Target == /\ regular + early = 0 /\ sent' = TRUE
          /\ UNCHANGED <<regular, early, available, skipped>>
Next == ~sent /\ (Enter \/ Serve \/ Target)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

Bound == skipped + 2 * regular + early + (IF available THEN 1 ELSE 0) <= 2 * Others + 1
Progress == <>sent
=============================================================================
