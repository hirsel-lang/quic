--------------------------- MODULE HystartRounds ---------------------------
EXTENDS Naturals, FiniteSets

CONSTANT Packets
VARIABLES sent, pending, marker, rounds, boundary, counted
vars == <<sent, pending, marker, rounds, boundary, counted>>

Init == /\ sent = 0 /\ pending = {} /\ marker = 0 /\ rounds = 0
        /\ boundary = 0 /\ counted = {}

Send == /\ sent < Packets
        /\ sent' = sent + 1
        /\ pending' = pending \cup {sent'}
        /\ marker' = IF marker = 0 THEN sent' ELSE marker
        /\ UNCHANGED <<rounds, boundary, counted>>

\* The first newly acknowledged packet sent after the last round ended
\* closes this round. A limited ACK closes it without spending a CSS round.
Ack(n, limited) ==
    LET closes == marker # 0 /\ n >= marker
    IN /\ n \in pending
       /\ pending' = pending \ {n}
       /\ marker' = IF closes THEN 0 ELSE marker
       /\ rounds' = IF closes /\ ~limited THEN rounds + 1 ELSE rounds
       /\ boundary' = IF n > boundary THEN sent ELSE boundary
       /\ counted' = IF n > boundary /\ ~limited THEN counted \cup {n} ELSE counted
       /\ UNCHANGED sent

Next == /\ rounds < 5
        /\ (Send \/ (\E n \in pending, limited \in BOOLEAN : Ack(n, limited)))

Spec == Init /\ [][Next]_vars
Rounds == /\ rounds = Cardinality(counted)
          /\ rounds <= 5
          /\ marker = (IF sent = boundary THEN 0 ELSE boundary + 1)
=============================================================================
