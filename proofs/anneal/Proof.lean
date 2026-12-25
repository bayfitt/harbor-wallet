module
prelude
public import Expected
import Anneal.MirWp.Execution

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp

private theorem valid_six_bool_args {args : List Val}
    (valid : checkArgsMatch args
      [.bool, .bool, .bool, .bool, .bool, .bool] = true) :
    ∃ ours confirmed frozen spent notification reserved,
      args = [.bool ours, .bool confirmed, .bool frozen,
              .bool spent, .bool notification, .bool reserved] := by
  let ⟨v0, r0, ha0, hv0, hr0⟩ := checkArgsMatch_cons_iff.mp valid
  let ⟨ours, he0⟩ := checkVal_bool_iff.mp hv0
  let ⟨v1, r1, ha1, hv1, hr1⟩ := checkArgsMatch_cons_iff.mp hr0
  let ⟨confirmed, he1⟩ := checkVal_bool_iff.mp hv1
  let ⟨v2, r2, ha2, hv2, hr2⟩ := checkArgsMatch_cons_iff.mp hr1
  let ⟨frozen, he2⟩ := checkVal_bool_iff.mp hv2
  let ⟨v3, r3, ha3, hv3, hr3⟩ := checkArgsMatch_cons_iff.mp hr2
  let ⟨spent, he3⟩ := checkVal_bool_iff.mp hv3
  let ⟨v4, r4, ha4, hv4, hr4⟩ := checkArgsMatch_cons_iff.mp hr3
  let ⟨notification, he4⟩ := checkVal_bool_iff.mp hv4
  let ⟨v5, r5, ha5, hv5, hr5⟩ := checkArgsMatch_cons_iff.mp hr4
  let ⟨reserved, he5⟩ := checkVal_bool_iff.mp hv5
  have hn := checkArgsMatch_nil_iff.mp hr5
  refine ⟨ours, confirmed, frozen, spent, notification, reserved, ?_⟩
  rw [ha0, he0, ha1, he1, ha2, he2, ha3, he3, ha4, he4, ha5, he5, hn]

private theorem run_selectable
    (ours confirmed frozen spent notification reserved : Bool) :
    Runs Captured.body_0 128
      [.bool ours, .bool confirmed, .bool frozen,
       .bool spent, .bool notification, .bool reserved]
      (.bool (Spec.eligible ours confirmed frozen spent notification reserved)) := by
  cases ours <;> cases confirmed <;> cases frozen <;> cases spent <;>
    cases notification <;> cases reserved <;> rfl

public theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
  · intro id body found
    cases id with
    | zero =>
      have same : Captured.program.bodies[0] = body := Option.some.inj found
      subst body
      refine bodyVerified_of_safe rfl rfl (fun args valid _ => ?_)
      unfold ValidEntryArgs at valid
      change checkArgsMatch args [.bool, .bool, .bool, .bool, .bool, .bool] = true at valid
      let ⟨ours, confirmed, frozen, spent, notification, reserved, hArgs⟩ :=
        valid_six_bool_args valid
      rw [hArgs]
      exact (run_initial_success (run_selectable
        ours confirmed frozen spent notification reserved)).1
    | succ id => cases found
  · refine ⟨Captured.body_0, rfl, ?_⟩
    intro ours confirmed frozen spent notification reserved
    exact behavior_of_returns rfl rfl
      (by
        unfold ValidEntryArgs
        change checkArgsMatch
          [.bool ours, .bool confirmed, .bool frozen,
           .bool spent, .bool notification, .bool reserved]
          [.bool, .bool, .bool, .bool, .bool, .bool] = true
        rfl)
      (run_initial_success (run_selectable
        ours confirmed frozen spent notification reserved)).2

end Proof
