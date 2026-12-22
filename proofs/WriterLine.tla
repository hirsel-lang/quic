---------------------------- MODULE WriterLine ----------------------------
\* The line that grants returned room (writers.hirsel), in units of 1/Turn of a packet.
\* No room is granted twice, and every writer in line gets its turn. What is queued claims the peer's
\* credit only when it is sent (claims.hirsel), so only the initial window sizes refills. An acknowledged unit
\* has been read, too.
\* Places are relative to where a new stream starts, which keeps the states finite.
\* Left out: the reserve for new streams, stream credit and shared slices.
EXTENDS Naturals, Sequences, FiniteSets, TLC
\* A Lazy stream may never use its turn. A Fresh one may be replaced by a new stream.
\* Keeps: a stream that asks again while it waits keeps its place. FALSE breaks Served.
CONSTANTS a, b, c, Lazy, Fresh, Window, Memory, Turn, Keeps, Writers, Bulk, BatchFloor
VARIABLES held, unsent, line, ahead, grant, offered, used, waits, due, over
vars == <<held, unsent, line, ahead, grant, offered, used, waits, due, over>>

Min(x, y) == IF x < y THEN x ELSE y
Max(x, y) == IF x > y THEN x ELSE y
Less(x, y) == IF x > y THEN x - y ELSE 0
\* The local backlog target has a floor of four driver batches, scaled down
\* with the other byte counts here. No copied write may exceed the hard limit.
Limit == Min(Memory, Max(BatchFloor, Window))
S == Writers
Wants == (a :> Bulk) @@ (b :> Bulk) @@ (c :> 1)
Total(f) == f[a] + f[b] + (IF c \in S THEN f[c] ELSE 0)
None == [s \in S |-> 0]
InLine(s) == \E k \in 1..Len(line) : line[k].id = s

\* Neither the grants nor the line inspect who owns the queued and in-flight units.
\* Project Send and Ack onto their totals. While enabled, each eventually advances
\* under the original per-stream fairness assumptions for a finite set of writers.
Init == /\ held = 0 /\ unsent = 0 /\ line = <<>> /\ ahead = None /\ grant = None
        /\ offered = {} /\ used = FALSE /\ waits = FALSE /\ due = FALSE /\ over = 0

\* turn_for for copied writes. As in wake_writers the share is fixed at the
\* beginning of the pass, even as the available memory m falls.
TurnFor(want, n, m, h, share) ==
  LET refill == Min(Window, Limit - Limit \div 4)
      part == Min(BatchFloor \div 4, Min(Limit \div 8, refill \div n))
      portion == IF want < Turn THEN Turn ELSE Max(part \div Turn, 1) * Turn
      threshold == IF want < Turn THEN want ELSE portion
      g == Min(Min(Max(want, portion), Max(share \div portion, 1) * portion), m)
      least == IF h > 0 THEN Min(threshold, Limit \div 2) ELSE 0
  IN IF g = 0 \/ g < least THEN 0 ELSE g

\* The loop of wake_writers: r is what it has done so far. The line moves by an equal part of what
\* each turn's writer asked for, and over is what that division left.
RECURSIVE Serve(_, _, _)
Serve(r, n, h) ==
  IF r.line = <<>> \/ r.waits THEN r
  ELSE LET w == Head(r.line)  g == TurnFor(w.want, n, r.m, h, r.share)
           moved == r.over + Min(g, w.want) IN
    IF g = 0 THEN [r EXCEPT !.waits = TRUE]
    ELSE Serve([r EXCEPT !.line = Tail(@), !.m = @ - g, !.grant[w.id] = @ + g,
                 !.offered = @ \cup {w.id},
                 !.over = moved % n, !.at = Max(@ + moved \div n, w.place)], n, h)

\* wake_writers, after held has become h.
Wake(h) ==
  LET kept == IF used THEN None ELSE grant
      m == Less(Limit - h, Total(kept))
      expires(l, g) == h = 0 /\ l /= <<>> /\ Total(g) > 0
  IN IF line = <<>> THEN
       /\ waits' = FALSE /\ ahead' = None /\ grant' = kept /\ used' = FALSE /\ due' = FALSE
       /\ UNCHANGED <<line, offered, over>>
     ELSE IF m = 0 THEN
       /\ grant' = kept /\ used' = expires(line, kept) /\ due' = expires(line, kept)
       /\ UNCHANGED <<line, offered, ahead, waits, over>>
     ELSE \E r \in {Serve([line |-> line, m |-> m, share |-> m \div Len(line), grant |-> kept, offered |-> offered,
                           at |-> Turn, over |-> over, waits |-> FALSE], Len(line), h)} :
          LET d == r.at - Turn
          IN /\ line' = [k \in 1..Len(r.line) |-> [r.line[k] EXCEPT !.place = Less(@, d)]]
             /\ ahead' = [s \in S |-> Less(ahead[s], d)]
             /\ grant' = r.grant /\ offered' = r.offered /\ waits' = r.waits /\ over' = r.over
             /\ used' = expires(r.line, r.grant) /\ due' = expires(r.line, r.grant)

Send == /\ unsent > 0 /\ held - unsent < Window
        /\ unsent' = unsent - 1
        /\ UNCHANGED <<held, line, ahead, grant, offered, used, waits, due, over>>
Ack == /\ held > unsent /\ held' = held - 1 /\ UNCHANGED unsent
       /\ Wake(held - 1)
Timeout == /\ due /\ UNCHANGED <<held, unsent>> /\ Wake(held)

\* write: writer_room, then end_turn. The caller may write whenever it likes.
Without(s) == SelectSeq(line, LAMBDA w : w.id /= s)
Insert(l, w) ==
  LET at == Cardinality({k \in 1..Len(l) : l[k].place <= w.place})
  IN SubSeq(l, 1, at) \o <<w>> \o SubSeq(l, at + 1, Len(l))
Write(s) ==
  LET want == Wants[s]
      loose == IF waits THEN 0 ELSE Less(Limit - held, Total(grant))
      n == Min(want, loose + grant[s])
      alone == line = <<>> /\ Total(grant) = 0
      rest == want - n
      \* A stream that used up its turn and wants more stands behind all the others.
      behind == IF rest > 0 /\ n > 0 /\ grant[s] > 0 /\ line /= <<>> THEN line[Len(line)].place ELSE 0
      fresh == IF alone THEN Turn ELSE Max(ahead[s] + n, behind)
      at == IF InLine(s) THEN CHOOSE k \in 1..Len(line) : line[k].id = s ELSE 0
      place == IF Keeps /\ at > 0 THEN Min(fresh, line[at].place + n) ELSE fresh
  IN /\ held' = held + n /\ unsent' = unsent + n
     /\ used' = TRUE /\ offered' = offered \ {s} /\ UNCHANGED over
     /\ ahead' = IF alone THEN ahead ELSE [ahead EXCEPT ![s] = fresh]
     /\ grant' = [grant EXCEPT ![s] = IF rest > 0 THEN 0 ELSE Less(@, n)]
     /\ IF rest > 0
        THEN /\ line' = IF Keeps /\ at > 0 /\ n = 0 THEN [line EXCEPT ![at].want = rest]
                          ELSE Insert(Without(s), [id |-> s, place |-> place, want |-> rest])
             /\ waits' = TRUE /\ due' = (due \/ held + n = 0)
        ELSE UNCHANGED <<line, waits, due>>

\* A new stream in the place of one that has finished.
Reopen(s) == /\ s \in Fresh /\ ~InLine(s) /\ ahead[s] > 0
             /\ ahead' = [ahead EXCEPT ![s] = 0]
             /\ UNCHANGED <<held, unsent, line, grant, offered, used, waits, due, over>>

Next == Send \/ Ack \/ (\E s \in S : Write(s) \/ Reopen(s)) \/ Timeout
Spec == /\ Init /\ [][Next]_vars /\ WF_vars(Timeout) /\ WF_vars(Ack) /\ WF_vars(Send)
        /\ \A s \in S \ Lazy : WF_vars(s \in offered /\ Write(s))

OnceOnly == /\ held + Total(grant) <= Limit
            /\ Limit <= Memory
            /\ held - unsent <= Window
Served == \A s \in S : InLine(s) ~> (~InLine(s))
============================================================================
