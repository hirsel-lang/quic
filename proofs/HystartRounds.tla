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
Ack(n, limited, earned) ==
    LET closes == marker # 0 /\ n >= marker
    IN /\ n \in pending
       /\ pending' = pending \ {n}
       /\ marker' = IF closes THEN 0 ELSE marker
       /\ rounds' = IF closes /\ ~limited THEN rounds + 1 ELSE rounds
       /\ boundary' = IF n > boundary THEN sent ELSE boundary
       /\ counted' = IF n > boundary /\ earned THEN counted \cup {n} ELSE counted
       /\ UNCHANGED sent

\* Whole-packet units. New bytes spend shared credit. Retransmissions
\* spend only the gate. The order of the two streams cannot create credit.
Min(a,b) == IF a < b THEN a ELSE b
CanFill(gap, free, a, b, retry, gate) ==
    LET first == Min(a, free)
        second == Min(b, free - first)
    IN gate >= gap /\ retry + first + second >= gap

ASSUME
    \A free,a,b,retry,gate \in 0..3, gap \in 1..4 :
        CanFill(gap,free,a,b,retry,gate) =
            (\E x \in 0..a, y \in 0..b, z \in 0..retry :
                x + y <= free /\ x + y + z = gap /\ gap <= gate)

\* A full flight earns growth. Below the window the pacer must
\* be the only obstacle to filling the remaining space.
Limited(gap, paced, demand) == gap > 0 /\ (~paced \/ ~demand)
Signals ==
    {<<Limited(g, p, d), g = 0 \/ (p /\ d)>> :
        g \in 0..1, p \in BOOLEAN, d \in BOOLEAN}

Next == /\ rounds < 5
        /\ (Send \/ (\E n \in pending, s \in Signals : Ack(n, s[1], s[2])))

Spec == Init /\ [][Next]_vars
Rounds == /\ rounds = Cardinality(counted)
          /\ rounds <= 5
          /\ marker = (IF sent = boundary THEN 0 ELSE boundary + 1)
=============================================================================
