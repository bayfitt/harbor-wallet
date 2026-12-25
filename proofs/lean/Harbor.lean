/- Independently stated invariants over mathematical integers and booleans.
   HarborRules.lean is generated from the shipped Rust, without hand edits. -/
import HarborRules

open Aeneas Aeneas.Std Result
namespace HarborProofs
open harbor_rules

/-- Turning on mobile data from off requires a deliberate acknowledgment.
    A request to turn it off always wins. -/
theorem mobile_consent (old requested confirmed : Bool) :
    mobile_after old requested confirmed = ok (requested && (old || confirmed)) := by
  cases old <;> cases requested <;> cases confirmed <;> rfl

/-- All six conditions are necessary and together sufficient. -/
theorem coin_selection (ours confirmed frozen spent notification reserved : Bool) :
    selectable ours confirmed frozen spent notification reserved =
      ok (ours && confirmed && !(frozen || spent || notification || reserved)) := by
  cases ours <;> cases confirmed <;> cases frozen <;> cases spent <;>
    cases notification <;> cases reserved <;> rfl

theorem progress (genesis stale gap : Bool) (tip headers verified scanned : Std.U32) :
    current genesis stale gap tip headers verified scanned = ok true ↔
      genesis = true ∧ stale = false ∧ gap = false ∧ tip.val > 0 ∧
        headers.val = tip.val ∧ verified.val = tip.val ∧ scanned.val = tip.val := by
  cases genesis <;> cases stale <;> cases gap <;>
    simp [current, UScalar.eq_equiv, bne_iff_ne]
  split_ifs <;> simp_all
  omega

/-- True for precisely the lower half of the nonzero secp256k1 scalars.
    This is a policy on public signatures. It says nothing about the ECDSA
    equations, secret-dependent timing or Bitcoin historical consensus. -/
def secpOrder : Nat :=
  0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

def scalar (a b c d : Std.U64) : Nat :=
  a.val * 2^192 + b.val * 2^128 + c.val * 2^64 + d.val

theorem low_s (a b c d : Std.U64) :
    canonical_s a b c d = ok true ↔
      0 < scalar a b c d ∧ 2 * scalar a b c d < secpOrder := by
  have B (x : Std.U64) : x.val < 18446744073709551616 := by
    have h := UScalar.hSize x
    rw [UScalar.size_UScalarTyU64, U64.size, U64.numBits, UScalarTy.U64_numBits_eq] at h
    exact h
  have ha := B a
  have hb := B b
  have hc := B c
  have hd := B d
  clear B
  simp [canonical_s, scalar, secpOrder, bne_iff_ne, UScalar.eq_equiv]
  split_ifs <;> simp only [Result.ok.injEq, decide_eq_true_eq, Bool.false_eq_true,
    true_iff, false_iff] <;> omega

/-- Success iff the payment is positive, the fee is within policy, the money
    supply bound holds and the outputs plus fee fit the inputs. -/
def allowed (x y f limit : Nat) : Prop :=
  0 < y ∧ x ≤ 2100000000000000 ∧ f ≤ limit ∧ y + f ≤ x

private theorem sub_success (x y : Std.U64) (h : y.val ≤ x.val) :
    ∃ z : Std.U64, x - y = ok z ∧ z.val + y.val = x.val := by
  have eq : x - y = UScalar.sub x y := rfl
  rw [eq]
  unfold UScalar.sub
  rw [ite_eq_right (by omega)]
  refine ⟨_, rfl, ?_⟩
  have hx : x.val < 18446744073709551616 := by
    have hsize := UScalar.hSize x
    rw [UScalar.size_UScalarTyU64, U64.size, U64.numBits, UScalarTy.U64_numBits_eq] at hsize
    exact hsize
  change (BitVec.ofNat 64 (x.val - y.val)).toNat + y.val = x.val
  rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]
  omega

theorem exact_change (x y f limit : Std.U64) :
    (∃ z : Std.U64, available_change x y f limit = ok (some z) ∧
      z.val + y.val + f.val = x.val ∧ allowed x.val y.val f.val limit.val)
    ∨ (available_change x y f limit = ok none ∧ ¬allowed x.val y.val f.val limit.val) := by
  unfold available_change allowed
  have money : MAX_MONEY.val = 2100000000000000 := by unfold MAX_MONEY; rfl
  simp only [gt_iff_lt, UScalar.lt_equiv, UScalar.eq_equiv, money]
  have zero : (0#u64).val = 0 := rfl
  rw [zero]
  split
  · right; exact ⟨rfl, by omega⟩
  split
  · right; exact ⟨rfl, by omega⟩
  split
  · right; exact ⟨rfl, by omega⟩
  split
  · right; exact ⟨rfl, by omega⟩
  obtain ⟨rest, he, hr⟩ := sub_success x y (by omega)
  rw [he]
  simp only [bind_ok]
  split
  · right; exact ⟨rfl, by omega⟩
  obtain ⟨change, he', hc⟩ := sub_success rest f (by omega)
  rw [he']
  left
  exact ⟨change, by simp only [bind_ok], by omega, by omega⟩

#print axioms mobile_consent
#print axioms coin_selection
#print axioms progress
#print axioms low_s
#print axioms exact_change

end HarborProofs
