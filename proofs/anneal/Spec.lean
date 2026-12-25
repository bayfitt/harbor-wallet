module
prelude
public import Trusted.MirSemantics

@[expose] public section

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

/-- Only the tuple (ours, confirmed, frozen, spent, notification, reserved)
    = (true, true, false, false, false, false) is eligible. -/
def eligible (ours confirmed frozen spent notification reserved : Bool) : Bool :=
  match ours, confirmed, frozen, spent, notification, reserved with
  | true, true, false, false, false, false => true
  | _, _, _, _, _, _ => false

def specs : Specs :=
  { safety := fun _ _ => True
    property := fun program =>
      ∃ body, program.bodies = [body] ∧
        ∀ ours confirmed frozen spent notification reserved : Bool,
          Behavior (entryProgForBody program 0)
            { args := [.bool ours, .bool confirmed, .bool frozen,
                       .bool spent, .bool notification, .bool reserved] }
            (.returned ⟨.bool (eligible ours confirmed frozen spent notification reserved),
                        ⟨[]⟩⟩) }

end Spec

end
