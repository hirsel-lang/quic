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

\* Payload needed to cover a positive wire gap, with the shortest framing.
Min(a,b) == IF a < b THEN a ELSE b
Payload(gap, mtu, overhead) ==
    LET full == (gap - 1) \div mtu
        tail == gap - full * mtu
    IN full * (mtu - overhead) + tail - Min(tail - 1, overhead)

CanFill(gap, free, a, b, retry, gate, mtu, overhead) ==
    LET first == Min(a, free)
        second == Min(b, free - first)
    IN gate >= gap /\ retry + first + second >= Payload(gap, mtu, overhead)

Wire(n, mtu, overhead) ==
    LET capacity == mtu - overhead
    IN n + ((n + capacity - 1) \div capacity) * overhead

ASSUME
    \A mtu \in 2..6 : \A h \in 0..(mtu-1), gap \in 1..20, n \in 0..20 :
        (n >= Payload(gap,mtu,h)) = (Wire(n,mtu,h) >= gap)

ASSUME
    \A h \in 0..1, free,a,b,retry \in 0..3, gate \in 0..6, gap \in 1..6 :
        CanFill(gap,free,a,b,retry,gate,3,h) =
            (\E x \in 0..a, y \in 0..b, z \in 0..retry :
                x + y <= free /\ Wire(x+y+z,3,h) >= gap /\ gap <= gate)

\* A full flight earns growth. Below the window the pacer must
\* be the only obstacle to filling the remaining space.
Limited(gap, paced, demand) == gap > 0 /\ (~paced \/ ~demand)
\* A pacing wake may wait for a batch. It cannot grant an early
\* packet, wait past the first usable tick, or postpone another timer.
Due(bytes, rate, period) == 1 + (bytes * period - 1) \div rate
ASSUME
    \A rate, period \in 1..8, credit \in 0..3, tick \in 1..8,
       repair, probe \in BOOLEAN :
        LET first == Due(4 - credit, rate, period)
            refill == Due(40 - credit, rate, period)
            bulk == ~(repair \/ probe)
            wake == IF ~bulk \/ first > tick THEN first ELSE Min(tick, refill)
            earned(t) == credit + (t * rate) \div period
        IN /\ earned(wake) >= 4
           /\ earned(first - 1) < 4
           /\ wake <= refill
           /\ (wake > tick => wake = first)
           /\ (bulk /\ wake < tick => earned(wake) >= 40)
           /\ (repair \/ probe => wake = first)
           /\ \A other \in 0..10 : Min(other, wake) <= other

\* BBR measures delivery from the first sampled send on the path, even
\* with handshake bytes outstanding. Idle restarts keep the probe clock.
Sample(b, now, busy) ==
    [started |-> TRUE,
     delivery |-> IF ~b.started \/ ~busy THEN now ELSE b.delivery,
     probe |-> IF ~b.started THEN now ELSE b.probe]

ASSUME
    \A origin \in {0, 1, 5, 86400}, handshake, busy \in BOOLEAN,
       gap \in 0..6, rtt \in 1..4 :
        LET empty == [started |-> FALSE, delivery |-> 0, probe |-> 0]
            first == Sample(empty, origin, handshake)
            next == Sample(first, origin + gap, busy)
            ack == origin + gap + rtt
            span == IF busy THEN gap + rtt ELSE rtt
            rate == 1200 \div (ack - next.delivery)
        IN /\ first.delivery = origin
           /\ (ack - next.probe >= 5) = (gap + rtt >= 5)
           /\ rate = 1200 \div span
           /\ Due(100, rate, 1) <= span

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
