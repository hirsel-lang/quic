---------------------------- MODULE WriterLine ----------------------------
\* The line that grants returned room (writers.hirsel), in units of half a packet.
\* No room is granted twice, and every writer in line gets its turn. What is queued claims the peer's
\* credit only when it is sent (claims.hirsel), so the line never looks at it. An acknowledged half
\* has been read, too.
\* Places are relative to where a new stream starts, which keeps the states finite.
\* Left out: the reserve for new streams, stream credit and shared slices.
EXTENDS Naturals, Sequences, FiniteSets, TLC
\* A Lazy stream may never use its turn. A Fresh one may be replaced by a new stream.
\* Keeps: a stream that asks again while it waits keeps its place. FALSE breaks Served.
CONSTANTS a, b, c, Lazy, Fresh, Window, Memory, Turn, Keeps
VARIABLES held, unsent, line, ahead, grant, offered, used, waits, due, over
vars == <<held, unsent, line, ahead, grant, offered, used, waits, due, over>>

Min(x, y) == IF x < y THEN x ELSE y
Max(x, y) == IF x > y THEN x ELSE y
Less(x, y) == IF x > y THEN x - y ELSE 0
S == {a, b, c}
Wants == (a :> 3) @@ (b :> 3) @@ (c :> 1)
Total(f) == f[a] + f[b] + f[c]
None == [s \in S |-> 0]
InLine(s) == \E k \in 1..Len(line) : line[k].id = s

Init == /\ held = None /\ unsent = None /\ line = <<>> /\ ahead = None /\ grant = None
        /\ offered = {} /\ used = FALSE /\ waits = FALSE /\ due = FALSE /\ over = 0

\* turn_for
TurnFor(want, n, m, h) ==
  LET share == m \div n
      g == Min(Min(Max(want, Turn), Max(share \div Turn, 1) * Turn), m)
      least == IF h > 0 THEN Min(Turn, Memory \div 2) ELSE 0
  IN IF g = 0 \/ g < Min(least, want) THEN 0 ELSE g

\* The loop of wake_writers: r is what it has done so far. The line moves by an equal part of what
\* each turn's writer asked for, and over is what that division left.
RECURSIVE Serve(_, _, _)
Serve(r, n, h) ==
  IF r.line = <<>> \/ r.waits THEN r
  ELSE LET w == Head(r.line)  g == TurnFor(w.want, n, r.m, h)
           moved == r.over + Min(g, w.want) IN
    IF g = 0 THEN [r EXCEPT !.waits = TRUE]
    ELSE Serve([r EXCEPT !.line = Tail(@), !.m = @ - g, !.grant[w.id] = @ + g,
                 !.offered = @ \cup {w.id},
                 !.over = moved % n, !.at = Max(@ + moved \div n, w.place)], n, h)

\* wake_writers, after held has become h.
Wake(h) ==
  LET kept == IF used THEN None ELSE grant
      m == Less(Memory - Total(h), Total(kept))
      expires(l, g) == Total(h) = 0 /\ l /= <<>> /\ Total(g) > 0
  IN IF line = <<>> THEN
       /\ waits' = FALSE /\ ahead' = None /\ grant' = kept /\ used' = FALSE /\ due' = FALSE
       /\ UNCHANGED <<line, offered, over>>
     ELSE IF m = 0 THEN
       /\ grant' = kept /\ used' = expires(line, kept) /\ due' = expires(line, kept)
       /\ UNCHANGED <<line, offered, ahead, waits, over>>
     ELSE \E r \in {Serve([line |-> line, m |-> m, grant |-> kept, offered |-> offered,
                           at |-> Turn, over |-> over, waits |-> FALSE], Len(line), Total(h))} :
          LET d == r.at - Turn
          IN /\ line' = [k \in 1..Len(r.line) |-> [r.line[k] EXCEPT !.place = Less(@, d)]]
             /\ ahead' = [s \in S |-> Less(ahead[s], d)]
             /\ grant' = r.grant /\ offered' = r.offered /\ waits' = r.waits /\ over' = r.over
             /\ used' = expires(r.line, r.grant) /\ due' = expires(r.line, r.grant)

\* write_stream_frame: half a packet leaves, and claims credit.
Send(s) == /\ unsent[s] > 0 /\ Total(held) - Total(unsent) < Window
           /\ unsent' = [unsent EXCEPT ![s] = @ - 1]
           /\ UNCHANGED <<held, line, ahead, grant, offered, used, waits, due, over>>
Ack(s) == /\ held[s] > unsent[s]
          /\ held' = [held EXCEPT ![s] = @ - 1] /\ UNCHANGED unsent
          /\ Wake([held EXCEPT ![s] = @ - 1])
Timeout == /\ due /\ UNCHANGED <<held, unsent>> /\ Wake(held)

\* write: writer_room, then end_turn. The caller may write whenever it likes.
Without(s) == SelectSeq(line, LAMBDA w : w.id /= s)
Insert(l, w) ==
  LET at == Cardinality({k \in 1..Len(l) : l[k].place <= w.place})
  IN SubSeq(l, 1, at) \o <<w>> \o SubSeq(l, at + 1, Len(l))
Write(s) ==
  LET want == Wants[s]
      loose == IF waits THEN 0 ELSE Less(Memory - Total(held), Total(grant))
      n == Min(want, loose + grant[s])
      alone == line = <<>> /\ Total(grant) = 0
      rest == want - n
      \* A stream that used up its turn and wants more stands behind all the others.
      behind == IF rest > 0 /\ n > 0 /\ grant[s] > 0 /\ line /= <<>> THEN line[Len(line)].place ELSE 0
      fresh == IF alone THEN Turn ELSE Max(ahead[s] + n, behind)
      at == IF InLine(s) THEN CHOOSE k \in 1..Len(line) : line[k].id = s ELSE 0
      place == IF Keeps /\ at > 0 THEN Min(fresh, line[at].place + n) ELSE fresh
  IN /\ held' = [held EXCEPT ![s] = @ + n] /\ unsent' = [unsent EXCEPT ![s] = @ + n]
     /\ used' = TRUE /\ offered' = offered \ {s} /\ UNCHANGED over
     /\ ahead' = IF alone THEN ahead ELSE [ahead EXCEPT ![s] = fresh]
     /\ grant' = [grant EXCEPT ![s] = IF rest > 0 THEN 0 ELSE Less(@, n)]
     /\ IF rest > 0
        THEN /\ line' = IF Keeps /\ at > 0 /\ n = 0 THEN [line EXCEPT ![at].want = rest]
                          ELSE Insert(Without(s), [id |-> s, place |-> place, want |-> rest])
             /\ waits' = TRUE /\ due' = (due \/ Total(held) + n = 0)
        ELSE UNCHANGED <<line, waits, due>>

\* A new stream in the place of one that has finished.
Reopen(s) == /\ s \in Fresh /\ ~InLine(s) /\ ahead[s] > 0
             /\ ahead' = [ahead EXCEPT ![s] = 0]
             /\ UNCHANGED <<held, unsent, line, grant, offered, used, waits, due, over>>

Next == (\E s \in S : Send(s) \/ Ack(s) \/ Write(s) \/ Reopen(s)) \/ Timeout
Spec == /\ Init /\ [][Next]_vars /\ WF_vars(Timeout)
        /\ \A s \in S : WF_vars(Ack(s))
        \* The stream whose turn is oldest sends first, so none is passed over for ever.
        /\ \A s \in S : SF_vars(Send(s))
        /\ \A s \in S \ Lazy : WF_vars(s \in offered /\ Write(s))

OnceOnly == /\ Total(held) + Total(grant) <= Memory
            /\ Total(held) - Total(unsent) <= Window
Served == \A s \in S : InLine(s) ~> (~InLine(s))
============================================================================
