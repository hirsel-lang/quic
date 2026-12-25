import Credit
import Lean.Elab.Command

set_option warningAsError true
set_option linter.unusedSimpArgs false

/-! Conservation of QUIC receive credit, over the arithmetic extracted from `credit.hirsel`.
The README beside this file says what is modelled by hand. -/

namespace QuicCredit
open «hirsel.ai/quic».quic

/-! ## The extracted arithmetic, exactly -/

theorem add_ok {a b c : UInt64} (h : Hirsel.checkedAdd a b = .ok c) :
    c.toNat = a.toNat + b.toNat := by
  unfold Hirsel.checkedAdd Hirsel.int.checked_add at h
  by_cases fits : Hirsel.Width.toNat a + Hirsel.Width.toNat b < Hirsel.Width.size UInt64
  · simp only [fits, ite_true] at h
    cases h
    exact UInt64.toNat_ofNat_of_lt' fits
  · simp only [fits, ite_false] at h
    cases h

theorem add_some {a b : UInt64} (h : a.toNat + b.toNat < 2 ^ 64) :
    ∃ c, Hirsel.checkedAdd a b = .ok c ∧ c.toNat = a.toNat + b.toNat := by
  have fits : Hirsel.Width.toNat a + Hirsel.Width.toNat b < Hirsel.Width.size UInt64 := h
  refine ⟨UInt64.ofNat (a.toNat + b.toNat), ?_, UInt64.toNat_ofNat_of_lt' h⟩
  simp only [Hirsel.checkedAdd, Hirsel.int.checked_add, fits, ite_true]
  rfl

theorem div_ok (w d : UInt64) (pos : 0 < d.toNat) :
    ∃ q, Hirsel.checkedDiv w d = .ok q ∧ q.toNat = w.toNat / d.toNat := by
  have small : w.toNat / d.toNat < 2 ^ 64 := Nat.lt_of_le_of_lt (Nat.div_le_self _ _) w.toNat_lt
  refine ⟨UInt64.ofNat (w.toNat / d.toNat), ?_, UInt64.toNat_ofNat_of_lt' small⟩
  have : ¬ Hirsel.Width.toNat d = 0 := fun h => by
    simp only [Hirsel.Width.toNat] at h
    omega
  simp only [Hirsel.checkedDiv, this, ite_false]
  rfl

def share (w : Nat) : Nat := if w < 4096 then w / 2 else if w < 16384 then 2048 else w / 8

theorem share_small (w : Nat) : share w ≤ w / 2 := by
  unfold share; split <;> (try split) <;> omega

theorem share_ok (w : UInt64) : ∃ s, credit_share w = .ok s ∧ s.toNat = share w.toNat := by
  have a : (4096 : UInt64).toNat = 4096 := rfl
  have b : (16384 : UInt64).toNat = 16384 := rfl
  obtain ⟨h, hh, half⟩ := div_ok w 2 (by decide)
  obtain ⟨e, he, eighth⟩ := div_ok w 8 (by decide)
  unfold credit_share share
  by_cases s : w < (4096 : UInt64)
  · refine ⟨h, by simp [s, hh, bind, Except.bind, pure, Except.pure], ?_⟩
    have := UInt64.lt_iff_toNat_lt.mp s
    rw [ite_eq_left (by omega), half]; rfl
  · have big : ¬ w.toNat < 4096 := fun l => s (UInt64.lt_iff_toNat_lt.mpr (by omega))
    by_cases m : w < (16384 : UInt64)
    · refine ⟨2048, by simp [s, m, pure, Except.pure], ?_⟩
      have := UInt64.lt_iff_toNat_lt.mp m
      rw [ite_eq_right big, ite_eq_left (by omega)]; rfl
    · have bigger : ¬ w.toNat < 16384 := fun l => m (UInt64.lt_iff_toNat_lt.mpr (by omega))
      refine ⟨e, by simp [s, m, he, bind, Except.bind, pure, Except.pure], ?_⟩
      rw [ite_eq_right big, ite_eq_right bigger, eighth]; rfl

/-- An update is due on a stream with window `w`, limit `l` and `r` bytes read. -/
def Due (w l r : Nat) : Prop := l < r + w ∧ l + share w ≤ r + w

/-- An update is due on the connection, whose peer has used `a`. -/
def DueAll (w l a r : Nat) : Prop := l < r + w ∧ (l + share w ≤ r + w ∨ l + l ≤ r + w + a)

/-- Each law is a predicate on an implementation, so that a broken one can be shown to fail it. -/
def UseLaw (f : UInt64 → UInt64 → UInt64 → Except Hirsel.Cause (Option UInt64)) : Prop :=
  ∀ l a n, a.toNat + n.toNat < 2 ^ 64 → ∃ o, f l a n = .ok o ∧
    match o with
    | some u => u.toNat = a.toNat + n.toNat ∧ u.toNat ≤ l.toNat
    | none => l.toNat < a.toNat + n.toNat

def StreamLaw (f : UInt64 → UInt64 → UInt64 → Except Hirsel.Cause (Option UInt64)) : Prop :=
  ∀ w l r, r.toNat + w.toNat < 2 ^ 64 → l.toNat + w.toNat < 2 ^ 64 → ∃ o, f w l r = .ok o ∧
    match o with
    | some v => v.toNat = r.toNat + w.toNat ∧ Due w.toNat l.toNat r.toNat
    | none => ¬ Due w.toNat l.toNat r.toNat

def ConnectionLaw (f : UInt64 → UInt64 → UInt64 → UInt64 → Except Hirsel.Cause (Option UInt64)) :
    Prop :=
  ∀ w l a r, r.toNat + w.toNat + a.toNat < 2 ^ 64 → l.toNat + l.toNat < 2 ^ 64 →
    l.toNat + w.toNat < 2 ^ 64 → ∃ o, f w l a r = .ok o ∧
    match o with
    | some v => v.toNat = r.toNat + w.toNat ∧ DueAll w.toNat l.toNat a.toNat r.toNat
    | none => ¬ DueAll w.toNat l.toNat a.toNat r.toNat

theorem use_law : UseLaw use_credit := by
  intro l a n fits
  obtain ⟨u, hu, sum⟩ := add_some fits
  by_cases past : u > l
  · refine ⟨none, by simp [use_credit, hu, past, bind, Except.bind, pure, Except.pure], ?_⟩
    have := UInt64.lt_iff_toNat_lt.mp past
    simp only; omega
  · refine ⟨some u, by simp [use_credit, hu, past, bind, Except.bind, pure, Except.pure], sum, ?_⟩
    have : ¬ l.toNat < u.toNat := fun h => past (UInt64.lt_iff_toNat_lt.mpr h)
    omega

theorem stream_law : StreamLaw stream_limit := by
  intro w l r nextFits limitFits
  obtain ⟨v, hv, sum⟩ := add_some nextFits
  obtain ⟨e, he, part⟩ := share_ok w
  have := share_small w.toNat
  obtain ⟨t, ht, least⟩ := add_some (a := l) (b := e) (by omega)
  have more : v > l ↔ l.toNat < v.toNat := UInt64.lt_iff_toNat_lt
  have enough : v ≥ t ↔ t.toNat ≤ v.toNat := UInt64.le_iff_toNat_le
  by_cases due : v > l ∧ v ≥ t
  · refine ⟨some v, ?_, sum, ?_⟩
    · simp [stream_limit, hv, he, ht, due.1, due.2, Hirsel.andAlso, bind, Except.bind, pure,
        Except.pure]
    · have := more.mp due.1; have := enough.mp due.2
      constructor <;> omega
  · refine ⟨none, ?_, ?_⟩
    · by_cases m : v > l
      · have e : ¬ v ≥ t := fun e => due ⟨m, e⟩
        simp [stream_limit, hv, he, ht, m, e, Hirsel.andAlso, bind, Except.bind, pure, Except.pure]
      · simp [stream_limit, hv, m, Hirsel.andAlso, bind, Except.bind, pure, Except.pure]
    · rintro ⟨m, e⟩
      exact due ⟨more.mpr (by omega), enough.mpr (by omega)⟩

theorem connection_law : ConnectionLaw connection_limit := by
  intro w l a r nextFits doubleFits limitFits
  obtain ⟨v, hv, sum⟩ := add_some (a := r) (b := w) (by omega)
  obtain ⟨e, he, part⟩ := share_ok w
  have := share_small w.toNat
  obtain ⟨t, ht, least⟩ := add_some (a := l) (b := e) (by omega)
  obtain ⟨p, hp, used⟩ := add_some (a := v) (b := a) (by omega)
  obtain ⟨d, hd, twice⟩ := add_some (a := l) (b := l) (by omega)
  have more : v > l ↔ l.toNat < v.toNat := UInt64.lt_iff_toNat_lt
  have enough : v ≥ t ↔ t.toNat ≤ v.toNat := UInt64.le_iff_toNat_le
  have last : p ≥ d ↔ d.toNat ≤ p.toNat := UInt64.le_iff_toNat_le
  by_cases due : v > l ∧ (v ≥ t ∨ p ≥ d)
  · refine ⟨some v, ?_, sum, by have := more.mp due.1; omega, ?_⟩
    · by_cases s : v ≥ t
      · simp [connection_limit, hv, he, ht, due.1, s, Hirsel.andAlso, Hirsel.orElse, bind,
          Except.bind, pure, Except.pure]
      · have := due.2.resolve_left s
        simp [connection_limit, hv, he, ht, hp, hd, due.1, s, this, Hirsel.andAlso, Hirsel.orElse,
          bind, Except.bind, pure, Except.pure]
    · rcases due.2 with s | s
      · have := enough.mp s; left; omega
      · have := last.mp s; right; omega
  · refine ⟨none, ?_, ?_⟩
    · by_cases m : v > l
      · have s : ¬ v ≥ t := fun s => due ⟨m, .inl s⟩
        have d : ¬ p ≥ d := fun s => due ⟨m, .inr s⟩
        simp [connection_limit, hv, he, ht, hp, hd, m, s, d, Hirsel.andAlso, Hirsel.orElse, bind,
          Except.bind, pure, Except.pure]
      · simp [connection_limit, hv, m, Hirsel.andAlso, bind, Except.bind, pure, Except.pure]
    · rintro ⟨m, s⟩
      refine due ⟨more.mpr (by omega), ?_⟩
      rcases s with s | s
      · exact .inl (enough.mpr (by omega))
      · exact .inr (last.mpr (by omega))

/-! ## A connection and its streams -/

/-- One receive half. `reset` is the reliable size of a reset stream, `dropped` the bytes a reset
gave up and `final` whether the final size is known. -/
structure Stream where
  limit : UInt64
  arrived : UInt64
  read : UInt64
  dropped : Nat
  reset : Option Nat
  final : Bool

/-- `read` counts dropped bytes too. `gone` is what retired streams carried. -/
structure Conn where
  limit : UInt64
  arrived : UInt64
  read : UInt64
  streams : List Stream
  gone : Nat

def fresh (s : UInt64) : Stream := ⟨s, 0, 0, 0, none, false⟩

/-- `raise_connection_credit`. -/
def Raised (w : UInt64) (c d : Conn) : Prop :=
  ∃ o, connection_limit w c.limit c.arrived c.read = .ok o ∧ d = { c with limit := o.getD c.limit }

/-- `raise_stream_credit`: nothing after the final size is known. -/
def StreamRaised (s : UInt64) (x y : Stream) : Prop :=
  (x.final = true ∧ y = x) ∨
  (x.final = false ∧ ∃ o, stream_limit s x.limit x.read = .ok o ∧ y = { x with limit := o.getD x.limit })

/-- How far a stream may be read. -/
def readable (x : Stream) : Nat :=
  match x.reset with
  | none => x.arrived.toNat
  | some reliable => max reliable x.read.toNat

/-- Every change `stream_rx.hirsel` and `endpoint_streams.hirsel` make to receive credit, for a
connection window `w` and a stream window `s`. -/
inductive Step (w s : UInt64) : Conn → Conn → Prop
  | opened {c : Conn} : Step w s c { c with streams := c.streams ++ [fresh s] }
  | receive {c d : Conn} {before after : List Stream} {x : Stream} {n high used : UInt64} {fin : Bool} :
      c.streams = before ++ x :: after → x.reset = none →
      use_credit x.limit x.arrived n = .ok (some high) →
      use_credit c.limit c.arrived n = .ok (some used) →
      Raised w { c with
        arrived := used
        streams := before ++ { x with arrived := high, final := x.final || fin } :: after } d →
      Step w s c d
  | read {c d : Conn} {before after : List Stream} {x y : Stream} {n mine all : UInt64} :
      c.streams = before ++ x :: after → x.read.toNat + n.toNat ≤ readable x →
      Hirsel.checkedAdd x.read n = .ok mine → Hirsel.checkedAdd c.read n = .ok all →
      StreamRaised s { x with read := mine } y →
      Raised w { c with read := all, streams := before ++ y :: after } d → Step w s c d
  | reset {c d : Conn} {before after : List Stream} {x : Stream} {n high used release all : UInt64}
      {reliable : Nat} :
      c.streams = before ++ x :: after → x.reset = none →
      use_credit x.limit x.arrived n = .ok (some high) →
      use_credit c.limit c.arrived n = .ok (some used) →
      release.toNat + max x.read.toNat reliable = high.toNat →
      Hirsel.checkedAdd c.read release = .ok all →
      Raised w { c with
        arrived := used
        read := all
        streams := before ++
          { x with arrived := high, dropped := release.toNat, reset := some reliable, final := true }
            :: after } d →
      Step w s c d
  | shrink {c d : Conn} {before after : List Stream} {x : Stream} {release all : UInt64}
      {old reliable : Nat} :
      c.streams = before ++ x :: after → x.reset = some old → reliable < old →
      release.toNat + max x.read.toNat reliable = max x.read.toNat old →
      Hirsel.checkedAdd c.read release = .ok all →
      Raised w { c with
        read := all
        streams := before ++
          { x with dropped := x.dropped + release.toNat, reset := some reliable } :: after } d →
      Step w s c d
  | retire {c : Conn} {before after : List Stream} {x : Stream} :
      c.streams = before ++ x :: after → x.final = true → readable x ≤ x.read.toNat →
      Step w s c { c with streams := before ++ after, gone := c.gone + x.arrived.toNat }

inductive Reachable (w s : UInt64) : Conn → Prop
  | start : Reachable w s ⟨w, 0, 0, [], 0⟩
  | step {c d} : Reachable w s c → Step w s c d → Reachable w s d

def arrivals (l : List Stream) : Nat := (l.map (·.arrived.toNat)).sum
def returns (l : List Stream) : Nat := (l.map fun x => x.read.toNat + x.dropped).sum

/-- What a stream still holds for its reader. -/
def unread (x : Stream) : Nat := x.arrived.toNat - x.read.toNat - x.dropped
def held (l : List Stream) : Nat := (l.map unread).sum

structure Whole (s : UInt64) (x : Stream) : Prop where
  kept : x.arrived.toNat ≤ x.limit.toNat
  bound : x.limit.toNat ≤ x.read.toNat + s.toNat
  settled : x.final = false → ¬ Due s.toNat x.limit.toNat x.read.toNat
  plain : x.reset = none → x.dropped = 0 ∧ x.read.toNat ≤ x.arrived.toNat
  cut : ∀ r, x.reset = some r → x.final = true ∧ x.dropped + max x.read.toNat r = x.arrived.toNat

structure Inv (w s : UInt64) (c : Conn) : Prop where
  used : c.arrived.toNat = arrivals c.streams + c.gone
  back : c.read.toNat = returns c.streams + c.gone
  kept : c.arrived.toNat ≤ c.limit.toNat
  bound : c.limit.toNat ≤ c.read.toNat + w.toNat
  settled : ¬ DueAll w.toNat c.limit.toNat c.arrived.toNat c.read.toNat
  each : ∀ x ∈ c.streams, Whole s x

/-! ## What a step's arithmetic means -/

theorem use_eq {l a n u : UInt64} (h : use_credit l a n = .ok (some u)) :
    u.toNat = a.toNat + n.toNat ∧ u.toNat ≤ l.toNat := by
  unfold use_credit at h
  cases e : Hirsel.checkedAdd a n with
  | error => simp [e, bind, Except.bind] at h
  | ok v =>
    by_cases past : v > l
    · simp [e, past, bind, Except.bind, pure, Except.pure] at h
    · simp [e, past, bind, Except.bind, pure, Except.pure] at h
      subst h
      have : ¬ l.toNat < v.toNat := fun q => past (UInt64.lt_iff_toNat_lt.mpr q)
      exact ⟨add_ok e, by omega⟩

theorem stream_eq {w l r : UInt64} {o : Option UInt64} (h : stream_limit w l r = .ok o) :
    l.toNat ≤ (o.getD l).toNat ∧ ¬ Due w.toNat (o.getD l).toNat r.toNat ∧
      ((o.getD l).toNat = l.toNat ∨ (o.getD l).toNat = r.toNat + w.toNat) := by
  obtain ⟨e, he, part⟩ := share_ok w
  unfold stream_limit at h
  cases hv : Hirsel.checkedAdd r w with
  | error => simp [hv, bind, Except.bind] at h
  | ok v =>
    have sum := add_ok hv
    have more : v > l ↔ l.toNat < v.toNat := UInt64.lt_iff_toNat_lt
    by_cases m : v > l
    · have := more.mp m
      cases ht : Hirsel.checkedAdd l e with
      | error => simp [hv, he, ht, m, Hirsel.andAlso, bind, Except.bind, pure, Except.pure] at h
      | ok t =>
        have least := add_ok ht
        have enough : v ≥ t ↔ t.toNat ≤ v.toNat := UInt64.le_iff_toNat_le
        by_cases s : v ≥ t
        · simp [hv, he, ht, m, s, Hirsel.andAlso, bind, Except.bind, pure, Except.pure] at h
          subst h
          refine ⟨by simp only [Option.getD_some]; omega, ?_, .inr sum⟩
          rintro ⟨q, _⟩
          simp only [Option.getD_some] at q
          omega
        · simp [hv, he, ht, m, s, Hirsel.andAlso, bind, Except.bind, pure, Except.pure] at h
          subst h
          refine ⟨Nat.le_refl _, ?_, .inl rfl⟩
          rintro ⟨_, q⟩
          simp only [Option.getD_none] at q
          exact s (enough.mpr (by omega))
    · simp [hv, m, Hirsel.andAlso, bind, Except.bind, pure, Except.pure] at h
      subst h
      refine ⟨Nat.le_refl _, ?_, .inl rfl⟩
      rintro ⟨q, _⟩
      simp only [Option.getD_none] at q
      exact m (more.mpr (by omega))

theorem connection_eq {w l a r : UInt64} {o : Option UInt64}
    (h : connection_limit w l a r = .ok o) :
    l.toNat ≤ (o.getD l).toNat ∧ ¬ DueAll w.toNat (o.getD l).toNat a.toNat r.toNat ∧
      ((o.getD l).toNat = l.toNat ∨ (o.getD l).toNat = r.toNat + w.toNat) := by
  obtain ⟨e, he, part⟩ := share_ok w
  unfold connection_limit at h
  cases hv : Hirsel.checkedAdd r w with
  | error => simp [hv, bind, Except.bind] at h
  | ok v =>
    have sum := add_ok hv
    have more : v > l ↔ l.toNat < v.toNat := UInt64.lt_iff_toNat_lt
    have raised : some v = o → l.toNat < v.toNat → l.toNat ≤ (o.getD l).toNat ∧
        ¬ DueAll w.toNat (o.getD l).toNat a.toNat r.toNat ∧
        ((o.getD l).toNat = l.toNat ∨ (o.getD l).toNat = r.toNat + w.toNat) := by
      rintro rfl lt
      refine ⟨by simp only [Option.getD_some]; omega, ?_, .inr sum⟩
      rintro ⟨q, _⟩
      simp only [Option.getD_some] at q
      omega
    by_cases m : v > l
    · have lt := more.mp m
      cases ht : Hirsel.checkedAdd l e with
      | error =>
        simp [hv, he, ht, m, Hirsel.andAlso, Hirsel.orElse, bind, Except.bind, pure, Except.pure] at h
      | ok t =>
        have least := add_ok ht
        have enough : v ≥ t ↔ t.toNat ≤ v.toNat := UInt64.le_iff_toNat_le
        by_cases s : v ≥ t
        · simp [hv, he, ht, m, s, Hirsel.andAlso, Hirsel.orElse, bind, Except.bind, pure,
            Except.pure] at h
          exact raised h lt
        · cases hp : Hirsel.checkedAdd v a with
          | error =>
            simp [hv, he, ht, hp, m, s, Hirsel.andAlso, Hirsel.orElse, bind, Except.bind, pure,
              Except.pure] at h
          | ok p =>
            cases hd : Hirsel.checkedAdd l l with
            | error =>
              simp [hv, he, ht, hp, hd, m, s, Hirsel.andAlso, Hirsel.orElse, bind, Except.bind, pure,
                Except.pure] at h
            | ok d =>
              have used := add_ok hp
              have twice := add_ok hd
              have last : p ≥ d ↔ d.toNat ≤ p.toNat := UInt64.le_iff_toNat_le
              by_cases q : p ≥ d
              · simp [hv, he, ht, hp, hd, m, s, q, Hirsel.andAlso, Hirsel.orElse, bind, Except.bind,
                  pure, Except.pure] at h
                exact raised h lt
              · simp [hv, he, ht, hp, hd, m, s, q, Hirsel.andAlso, Hirsel.orElse, bind, Except.bind,
                  pure, Except.pure] at h
                subst h
                refine ⟨Nat.le_refl _, ?_, .inl rfl⟩
                rintro ⟨_, k⟩
                simp only [Option.getD_none] at k
                rcases k with k | k
                · exact s (enough.mpr (by omega))
                · exact q (last.mpr (by omega))
    · simp [hv, m, Hirsel.andAlso, bind, Except.bind, pure, Except.pure] at h
      subst h
      refine ⟨Nat.le_refl _, ?_, .inl rfl⟩
      rintro ⟨q, _⟩
      simp only [Option.getD_none] at q
      exact m (more.mpr (by omega))

/-! ## The invariant -/

theorem arrivals_at (a b : List Stream) (x : Stream) :
    arrivals (a ++ x :: b) = arrivals (a ++ b) + x.arrived.toNat := by
  simp [arrivals, List.sum_append]; omega

theorem returns_at (a b : List Stream) (x : Stream) :
    returns (a ++ x :: b) = returns (a ++ b) + x.read.toNat + x.dropped := by
  simp [returns, List.sum_append]; omega

theorem swapped {s : UInt64} {a b : List Stream} {x y : Stream}
    (h : ∀ z ∈ a ++ x :: b, Whole s z) (hy : Whole s y) : ∀ z ∈ a ++ y :: b, Whole s z := by
  intro z hz
  simp only [List.mem_append, List.mem_cons] at h hz
  rcases hz with hz | rfl | hz
  · exact h z (.inl hz)
  · exact hy
  · exact h z (.inr (.inr hz))

/-- Raising the connection's limit restores what the counters alone must satisfy. -/
theorem raise_keeps {w s : UInt64} {c d : Conn} (h : Raised w c d)
    (used : c.arrived.toNat = arrivals c.streams + c.gone)
    (back : c.read.toNat = returns c.streams + c.gone)
    (kept : c.arrived.toNat ≤ c.limit.toNat) (bound : c.limit.toNat ≤ c.read.toNat + w.toNat)
    (each : ∀ x ∈ c.streams, Whole s x) : Inv w s d := by
  obtain ⟨o, ok, rfl⟩ := h
  obtain ⟨grows, settled, which⟩ := connection_eq ok
  exact ⟨used, back, by simp only; omega, by simp only; omega, settled, each⟩

theorem step_keeps {w s : UInt64} {c d : Conn} (inv : Inv w s c) (h : Step w s c d) :
    Inv w s d := by
  obtain ⟨used, back, kept, bound, settled, each⟩ := inv
  cases h with
  | opened =>
    refine ⟨?_, ?_, kept, bound, settled, ?_⟩
    · simp only [arrivals_at c.streams [] (fresh s), List.append_nil]; exact used
    · simp only [returns_at c.streams [] (fresh s), List.append_nil]; exact back
    · intro x hx
      simp only [List.mem_append, List.mem_singleton] at hx
      rcases hx with hx | rfl
      · exact each x hx
      · refine ⟨Nat.zero_le _, ?_, ?_, fun _ => ⟨rfl, Nat.le_refl _⟩, (fun r hr => by cases hr)⟩
        · simp [fresh]
        · rintro _ ⟨q, _⟩
          simp [fresh] at q
  | @receive _ before after x n high all fin at_ plain mine total raised =>
    obtain ⟨m, mk⟩ := use_eq mine
    obtain ⟨t, tk⟩ := use_eq total
    rw [at_] at used back each
    rw [arrivals_at] at used
    rw [returns_at] at back
    have wx := each x (by simp)
    have := wx.plain plain
    refine raise_keeps raised ?_ ?_ tk bound (swapped each ⟨mk, wx.bound, ?_, ?_, ?_⟩)
    · simp only [arrivals_at]; omega
    · simp only [returns_at]; omega
    · intro f
      simp only [Bool.or_eq_false_iff] at f
      exact wx.settled f.1
    · intro _; exact ⟨this.1, by simp only; omega⟩
    · intro r hr
      simp only [plain] at hr
      cases hr
  | @read _ before after x y n mine all at_ within own total sraised raised =>
    have m := add_ok own
    have t := add_ok total
    rw [at_] at used back each
    rw [arrivals_at] at used
    rw [returns_at] at back
    have wx := each x (by simp)
    have whole : Whole s y ∧ y.arrived = x.arrived ∧ y.read = mine ∧ y.dropped = x.dropped := by
      have plain : x.reset = none → x.dropped = 0 ∧ mine.toNat ≤ x.arrived.toNat := by
        intro e
        simp only [readable, e] at within
        exact ⟨(wx.plain e).1, by omega⟩
      have cut : ∀ r, x.reset = some r →
          x.final = true ∧ x.dropped + max mine.toNat r = x.arrived.toNat := by
        intro r e
        have := wx.cut r e
        simp only [readable, e] at within
        exact ⟨this.1, by omega⟩
      have := wx.kept
      have := wx.bound
      rcases sraised with ⟨f, rfl⟩ | ⟨f, o, ok, rfl⟩
      · refine ⟨⟨wx.kept, by simp only; omega, ?_, plain, cut⟩, rfl, rfl, rfl⟩
        intro g
        simp only at f g
        rw [f] at g; cases g
      · obtain ⟨grows, done, which⟩ := stream_eq ok
        simp only at grows done which
        exact ⟨⟨by simp only; omega, by simp only; omega, fun _ => done, plain, cut⟩, rfl, rfl, rfl⟩
    obtain ⟨wy, ya, yr, yd⟩ := whole
    refine raise_keeps raised ?_ ?_ kept (by simp only; omega) (swapped each wy)
    · simp only [arrivals_at, ya]; exact used
    · simp only [returns_at, yr, yd]; omega
  | @reset _ before after x n high all release back' reliable at_ plain mine total cut sum raised =>
    obtain ⟨m, mk⟩ := use_eq mine
    obtain ⟨t, tk⟩ := use_eq total
    have b := add_ok sum
    rw [at_] at used back each
    rw [arrivals_at] at used
    rw [returns_at] at back
    have wx := each x (by simp)
    have := wx.plain plain
    refine raise_keeps raised ?_ ?_ tk (by simp only; omega)
      (swapped each ⟨mk, wx.bound, (fun f => by cases f), (fun f => by cases f), ?_⟩)
    · simp only [arrivals_at]; omega
    · simp only [returns_at]; omega
    · intro r hr
      simp only [Option.some.injEq] at hr
      subst hr
      exact ⟨rfl, cut⟩
  | @shrink _ before after x release all old reliable at_ was less cut sum raised =>
    have b := add_ok sum
    rw [at_] at used back each
    rw [arrivals_at] at used
    rw [returns_at] at back
    have wx := each x (by simp)
    obtain ⟨f, whole⟩ := wx.cut old was
    refine raise_keeps raised ?_ ?_ kept (by simp only; omega)
      (swapped each ⟨wx.kept, wx.bound, wx.settled, (fun q => by cases q), ?_⟩)
    · simp only [arrivals_at]; exact used
    · simp only [returns_at]; omega
    · intro r hr
      simp only [Option.some.injEq] at hr
      subst hr
      exact ⟨f, by simp only; omega⟩
  | @retire before after x at_ _ done =>
    rw [at_] at used back each
    rw [arrivals_at] at used
    rw [returns_at] at back
    have wx := each x (by simp)
    have all : x.read.toNat + x.dropped = x.arrived.toNat := by
      cases e : x.reset with
      | none =>
        have := wx.plain e
        simp only [readable, e] at done
        omega
      | some r =>
        have := (wx.cut r e).2
        simp only [readable, e] at done
        omega
    refine ⟨by simp only; omega, by simp only; omega, kept, bound, settled, fun z hz => each z ?_⟩
    simp only [List.mem_append, List.mem_cons] at hz ⊢
    rcases hz with hz | hz
    · exact .inl hz
    · exact .inr (.inr hz)

theorem reachable_inv {w s : UInt64} {c : Conn} (h : Reachable w s c) : Inv w s c := by
  induction h with
  | start =>
    refine ⟨rfl, rfl, Nat.zero_le _, by simp, ?_, fun x hx => by cases hx⟩
    rintro ⟨q, _⟩
    simp at q
  | step _ s ih => exact step_keeps ih s

/-! ## What holds on every connection -/

section
variable {w s : UInt64} {c : Conn} (h : Reachable w s c)
include h

/-- What a stream still holds is what it received, less what was read or dropped. -/
theorem stream_parts {x : Stream} (hx : x ∈ c.streams) :
    x.read.toNat + x.dropped + unread x = x.arrived.toNat := by
  have wx := (reachable_inv h).each x hx
  unfold unread
  cases e : x.reset with
  | none => have := wx.plain e; omega
  | some r => have := (wx.cut r e).2; omega

theorem held_parts : returns c.streams + held c.streams = arrivals c.streams := by
  have all : ∀ l : List Stream, (∀ x ∈ l, x.read.toNat + x.dropped + unread x = x.arrived.toNat) →
      returns l + held l = arrivals l := by
    intro l
    induction l with
    | nil => intro _; rfl
    | cons x l ih =>
      intro each
      have a := each x (by simp)
      have b := ih fun y hy => each y (by simp [hy])
      simp only [returns, held, arrivals, List.map_cons, List.sum_cons] at b ⊢
      omega
  exact all c.streams fun x hx => stream_parts h hx

/-- Credit the peer has left, bytes nobody has read and read bytes not yet returned are the window. -/
theorem conserved : (c.limit.toNat - c.arrived.toNat) + held c.streams +
    (c.read.toNat + w.toNat - c.limit.toNat) = w.toNat := by
  have inv := reachable_inv h
  have := held_parts h
  have := inv.used; have := inv.back; have := inv.kept; have := inv.bound
  omega

/-- The same for an open stream. -/
theorem stream_conserved {x : Stream} (hx : x ∈ c.streams) (whole : x.reset = none) :
    (x.limit.toNat - x.arrived.toNat) + unread x +
      (x.read.toNat + s.toNat - x.limit.toNat) = s.toNat := by
  have wx := (reachable_inv h).each x hx
  have := wx.plain whole; have := wx.kept; have := wx.bound
  unfold unread
  omega

/-- All streams together never hold more than the connection window. -/
theorem memory_bound : held c.streams ≤ w.toNat := by
  have := conserved h
  omega

/-- Less than a share is held back from the connection, and less than the peer has left. -/
theorem credit_returns : c.read.toNat + w.toNat - c.limit.toNat = 0 ∨
    (c.read.toNat + w.toNat - c.limit.toNat < share w.toNat ∧
      c.read.toNat + w.toNat - c.limit.toNat < c.limit.toNat - c.arrived.toNat) := by
  have inv := reachable_inv h
  have := inv.kept
  have settled := inv.settled
  unfold DueAll at settled
  omega

/-- A peer without connection credit waits only for bytes nobody has read. -/
theorem blocked_means_unread (blocked : c.limit = c.arrived) : held c.streams = w.toNat := by
  have := conserved h
  have := credit_returns h
  rw [blocked] at *
  omega

/-- Less than a share is held back from a stream whose end is not known. -/
theorem stream_credit_returns {x : Stream} (hx : x ∈ c.streams) (going : x.final = false) :
    x.read.toNat + s.toNat - x.limit.toNat = 0 ∨
      x.read.toNat + s.toNat - x.limit.toNat < share s.toNat := by
  have := ((reachable_inv h).each x hx).settled going
  unfold Due at this
  omega

/-- Intermediate sums have machine-word headroom even if the next limit
would be too large to encode. -/
theorem arithmetic_headroom {n read : UInt64} (window : w.toNat ≤ 2 ^ 62)
    (more : c.arrived.toNat + n.toNat < 2 ^ 62) (some_read : read.toNat ≤ c.arrived.toNat + n.toNat) :
    ∃ o, use_credit c.limit c.arrived n = .ok o ∧
      ∀ used, o = some used → ∃ l, connection_limit w c.limit used read = .ok l := by
  have inv := reachable_inv h
  have := inv.bound; have := inv.back; have := inv.used; have := held_parts h
  obtain ⟨o, ok, law⟩ := use_law c.limit c.arrived n (by omega)
  refine ⟨o, ok, ?_⟩
  rintro used rfl
  simp only at law
  obtain ⟨l, lok, _⟩ := connection_law w c.limit used read (by omega) (by omega) (by omega)
  exact ⟨l, lok⟩

/-- QUIC-2: a receive and its credit update fit RFC 9000 §16. The absolute limit
includes the window beyond the read offset. Only intermediate sums may be wider. -/
theorem arithmetic_never_faults {n read : UInt64}
    (more : c.arrived.toNat + n.toNat ≤ 2 ^ 62 - 1)
    (some_read : read.toNat ≤ c.arrived.toNat + n.toNat)
    (forward : c.read.toNat ≤ read.toNat)
    (window : read.toNat + w.toNat ≤ 2 ^ 62 - 1) :
    ∃ o, use_credit c.limit c.arrived n = .ok o ∧
      ∀ used, o = some used → used.toNat ≤ 2 ^ 62 - 1 ∧
        ∃ l, connection_limit w c.limit used read = .ok l ∧
          (l.getD c.limit).toNat ≤ 2 ^ 62 - 1 := by
  have bound := (reachable_inv h).bound
  obtain ⟨o, ok, grant⟩ := arithmetic_headroom h (n := n) (read := read)
    (by omega) (by omega) some_read
  refine ⟨o, ok, ?_⟩
  rintro used rfl
  have := (use_eq ok).1
  obtain ⟨l, lok⟩ := grant used rfl
  have := (connection_eq lok).2.2
  exact ⟨by omega, l, lok, by omega⟩

end

/-- No step takes back credit the peer was given. -/
theorem sent_credit_stays {w s : UInt64} {c d : Conn} (step : Step w s c d) : c.limit.toNat ≤ d.limit.toNat := by
  have raise : ∀ {a b : Conn}, Raised w a b → a.limit.toNat ≤ b.limit.toNat := by
    rintro a b ⟨o, ok, rfl⟩
    exact (connection_eq ok).1
  cases step with
  | opened => exact Nat.le_refl _
  | receive _ _ _ _ r => have := raise r; exact this
  | read _ _ _ _ _ r => have := raise r; exact this
  | reset _ _ _ _ _ _ r => have := raise r; exact this
  | shrink _ _ _ _ _ r => have := raise r; exact this
  | retire => exact Nat.le_refl _

/-- A peer that keeps to a limit it was given, however late that update arrived, is not refused. -/
theorem never_refused {c : Conn} {known n : UInt64} (given : known.toNat ≤ c.limit.toNat)
    (keeps : c.arrived.toNat + n.toNat ≤ known.toNat) :
    ∃ used, use_credit c.limit c.arrived n = .ok (some used) := by
  have := known.toNat_lt
  obtain ⟨o, ok, law⟩ := use_law c.limit c.arrived n (by omega)
  cases o with
  | some u => exact ⟨u, ok⟩
  | none => simp only at law; omega

/-! ## Broken arithmetic fails the laws the proof rests on -/

/-- Takes credit without checking it. -/
theorem unchecked_use_fails : ¬ UseLaw fun _ a n => .ok (some (a + n)) := by
  intro h
  obtain ⟨_, e, law⟩ := h 0 0 1 (by decide)
  cases e
  exact absurd law.2 (by decide)

/-- Waits for half a window, which can leave half of it owed for a round trip. -/
theorem half_window_fails : ¬ StreamLaw fun w l r => .ok (if l + w / 2 ≤ r + w then some (r + w)
    else none) := by
  intro h
  obtain ⟨_, e, law⟩ := h 65536 65536 8192 (by decide) (by decide)
  cases e
  exact law (by unfold Due share; decide)

/-- Grants from what arrived, so unread bytes no longer count. -/
theorem unread_ignored_fails : ¬ ConnectionLaw fun w _ a _ => .ok (some (a + w)) := by
  intro h
  obtain ⟨_, e, law⟩ := h 8 8 8 0 (by decide) (by decide) (by decide)
  cases e
  exact absurd law.1 (by decide)

/-- Treats the connection as a stream, so unread streams can keep the peer from ever sending. -/
theorem missing_last_credit_fails : ¬ ConnectionLaw fun w l _ r => stream_limit w l r := by
  intro h
  obtain ⟨o, e, law⟩ := h 8 8 8 1 (by decide) (by decide) (by decide)
  have : stream_limit 8 8 1 = .ok none := rfl
  change stream_limit 8 8 1 = _ at e
  rw [this] at e
  cases e
  exact law (by unfold DueAll share; decide)

end QuicCredit

open Lean Elab Command in
run_cmd do
  let allowed := #[`propext, `Classical.choice, `Quot.sound]
  let mut theorems : Nat := 0
  for (name, info) in (← getEnv).constants.map₂.toList do
    unless `QuicCredit |>.isPrefixOf name do continue
    if let .thmInfo _ := info then
      theorems := theorems + 1
      for used in ← liftCoreM (collectAxioms name) do
        unless allowed.contains used do throwError "{name} depends on {used}"
  if theorems == 0 then throwError "the axiom audit found no theorem"
  logInfo m!"axiom audit: {theorems} theorems"
