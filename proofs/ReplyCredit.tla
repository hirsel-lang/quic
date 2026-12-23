--------------------------- MODULE ReplyCredit ---------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Slots, Budget, Calls
VARIABLES opened, read, held, staged, sent, acked, granted, limit
Init == /\ opened = 0 /\ limit = Slots
        /\ read = {} /\ held = {} /\ staged = {} /\ sent = {}
        /\ acked = {} /\ granted = {}
Live == 1..opened
Reserved == (staged \cup sent) \ acked
Charged == granted \ acked

Open == /\ opened < Calls /\ opened < limit
        /\ opened' = opened + 1
        /\ held' \in {held, held \cup {opened'}}
        /\ UNCHANGED <<read, staged, sent, acked, granted, limit>>
Read(i) == /\ i \notin read /\ read' = read \cup {i}
           /\ UNCHANGED <<opened, held, staged, sent, acked, granted, limit>>
Release(i) == /\ i \in held /\ held' = held \ {i}
              /\ UNCHANGED <<opened, read, staged, sent, acked, granted, limit>>
Stage(i) == /\ i \notin (staged \cup sent)
            /\ Cardinality(Reserved) < Slots
            /\ staged' = staged \cup {i}
            /\ UNCHANGED <<opened, read, held, sent, acked, granted, limit>>
\* An abandoned poll keeps the reservation. Only commit moves it to sent.
Commit(i) == /\ i \in staged /\ staged' = staged \ {i}
             /\ sent' = sent \cup {i}
             /\ UNCHANGED <<opened, read, held, acked, granted, limit>>
Ack(i) == /\ i \in sent \ acked /\ acked' = acked \cup {i}
          /\ UNCHANGED <<opened, read, held, staged, sent, granted, limit>>
Grant(i) == /\ i \in (read \cap sent) \ (held \cup granted)
            /\ i \in acked \/ Cardinality(Charged) < Budget
            /\ granted' = granted \cup {i} /\ limit' = limit + 1
            /\ UNCHANGED <<opened, read, held, staged, sent, acked>>
Next == Open \/ \E i \in Live : Read(i) \/ Release(i) \/ Stage(i) \/ Commit(i) \/ Ack(i) \/ Grant(i)

Sound == /\ granted \subseteq (read \cap sent) \ held
         /\ limit = Slots + Cardinality(granted)
         /\ opened <= limit
         /\ Cardinality(Reserved) <= Slots
         /\ Cardinality(Charged) <= Budget
         /\ Cardinality(Live \ (granted \cap acked)) <= Slots + Cardinality(Charged)
         /\ (opened < Calls /\ opened = limit => ENABLED Next)
==========================================================================
