import Lean
import CuratorLeaseCore.Proofs

/-!
Kernel Axiom Hygiene Gate (`CONF-004`).
Verifies every required safety theorem in `CuratorLeaseCore.Proofs` depends
strictly on Lean 4's three standard axioms `{propext, Classical.choice, Quot.sound}`
and rejects any additional assumptions introduced during extraction.
-/

namespace CuratorLeaseCore.CheckAxioms

open Lean

private def allowedAxioms : List Name :=
  [``propext, ``Classical.choice, ``Quot.sound]

private def requiredTheorems : List Name :=
  [ ``CuratorLeaseCore.Proofs.NonNegativeI64_parse_iff
  , ``CuratorLeaseCore.Proofs.PositiveI64_parse_iff
  , ``CuratorLeaseCore.Proofs.FencingToken_parse_iff
  , ``CuratorLeaseCore.Proofs.LeaseFencingToken_parse_iff
  , ``CuratorLeaseCore.Proofs.parse_wait_spec_iff
  , ``CuratorLeaseCore.Proofs.parse_max_active_cap_iff
  , ``CuratorLeaseCore.Proofs.parse_max_active_patch_iff
  , ``CuratorLeaseCore.Proofs.evaluate_rbac_refines_spec
  , ``CuratorLeaseCore.Proofs.evaluate_acquire_policy_refines_spec
  , ``CuratorLeaseCore.Proofs.coupled_fsm_refines_spec
  , ``CuratorLeaseCore.Proofs.fencing_strictly_monotonic
  , ``CuratorLeaseCore.Proofs.fencing_saturation_disables
  , ``CuratorLeaseCore.Proofs.disable_if_saturated_sound
  , ``CuratorLeaseCore.Proofs.manual_single_active_lease_exclusion
  , ``CuratorLeaseCore.Proofs.command_pool_fail_closed
  , ``CuratorLeaseCore.Proofs.pool_policy_bounds_sound
  , ``CuratorLeaseCore.Proofs.acquire_wait_strict_bounds_sound
  , ``CuratorLeaseCore.Proofs.waiter_outranks_strict_order
  , ``CuratorLeaseCore.Proofs.queue_sequence_exhaustion_fail_closed
  , ``CuratorLeaseCore.Proofs.direct_acquire_and_class_promotion_sound
  , ``CuratorLeaseCore.Proofs.acquire_policy_precedence_and_overlap_witnesses
  , ``CuratorLeaseCore.Proofs.terminal_states_irreversible
  , ``CuratorLeaseCore.Proofs.monotonic_deadline_inclusive_expiry
  , ``CuratorLeaseCore.Proofs.cancel_vs_grant_mutual_exclusion
  , ``CuratorLeaseCore.Proofs.release_evict_and_renew_input_sound
  , ``CuratorLeaseCore.Proofs.eviction_prevents_renewal
  , ``CuratorLeaseCore.Proofs.renewal_bounded_by_caps
  , ``CuratorLeaseCore.Proofs.watcher_mutation_isolation
  , ``CuratorLeaseCore.Proofs.rbac_default_deny_and_ownership_isolation
  , ``CuratorLeaseCore.Proofs.rbac_admin_tier_isolation
  , ``CuratorLeaseCore.Proofs.last_global_admin_self_lockout_guard
  , ``CuratorLeaseCore.Proofs.scope_validators_sound
  , ``CuratorLeaseCore.Proofs.pattern_bounds
  , ``CuratorLeaseCore.Proofs.scope_matches_sound
  , ``CuratorLeaseCore.Proofs.subject_matches_sound
  , ``CuratorLeaseCore.Proofs.prefix_boundary
  , ``CuratorLeaseCore.Proofs.role_aggregation_and_seallink_level_sound
  , ``CuratorLeaseCore.Proofs.claim_times_skew_sound
  ]

/-- Step C checks manifest entries against the gate. Also enforce the
reverse inclusion, so removing the last binding of any theorem fails here. -/
private def manifestTheorems : IO (List String) := do
  let src ← IO.FS.readFile "proof-manifest.json"
  let doc ← IO.ofExcept (Json.parse src)
  let proven ← IO.ofExcept (doc.getObjVal? "proven" >>= Json.getArr?)
  proven.toList.mapM fun row => IO.ofExcept (row.getObjVal? "lean_theorem" >>= Json.getStr?)

#eval show MetaM Unit from do
  let bound ← manifestTheorems
  let gated := requiredTheorems.map (·.toString)
  unless gated.eraseDups.length == gated.length do
    throwError "Duplicate theorem in the required list"
  for entry in bound do
    unless gated.contains entry do
      throwError "Ungated manifest theorem {entry}"
  for thm in requiredTheorems do
    unless bound.contains thm.toString do
      throwError "Missing manifest binding for {thm}"
    let axioms ← collectAxioms thm
    for ax in axioms do
      if !allowedAxioms.contains ax then
        throwError "FORBIDDEN AXIOM {ax} used by theorem {thm}"

end CuratorLeaseCore.CheckAxioms
