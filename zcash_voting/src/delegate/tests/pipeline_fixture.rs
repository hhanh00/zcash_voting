use super::*;
use crate::delegation_pipeline::{
    DelegationAccountIdentity, DelegationNote, DelegationNoteSource, DelegationPipeline,
};
use std::sync::Arc;

/// A test-local source returning the fixture's notes with dummy witnesses.
///
/// Upstream backs this fixture with a wallet database. This fork's pipeline
/// reads notes from the host instead, so the fixture hands them over directly.
/// `WalletNoteSource` and historical witness generation are covered by
/// `delegation_pipeline::tests`.
pub(in crate::delegate) struct FixtureNoteSource {
    notes: Vec<DelegationNote>,
}

impl DelegationNoteSource for FixtureNoteSource {
    fn notes_and_witnesses(
        &self,
        _snapshot_height: u64,
    ) -> Result<Vec<DelegationNote>, crate::VotingError> {
        Ok(self.notes.clone())
    }
}

/// A pipeline with two eligible notes and saved witnesses.
pub(in crate::delegate) fn pipeline_with_fixture_notes() -> DelegationPipeline<FixtureNoteSource> {
    let (db, round_params, hotkey, prepared) = prepared_wallet_delegation_fixture();
    let db = Arc::new(db);
    let witness_for = |note: &crate::NoteInfo| crate::WitnessData {
        note_commitment: note.commitment.clone(),
        position: note.position,
        auth_path: vec![vec![0; 32]; 32],
        root: round_params.nc_root.clone(),
    };
    {
        let conn = db.conn();
        let witnesses: Vec<_> = prepared.bundle_note_infos.iter().map(witness_for).collect();
        crate::storage::queries::store_witnesses(
            &conn,
            &prepared.round_id,
            &db.wallet_id(),
            0,
            &witnesses,
        )
        .unwrap();
    }
    let notes = prepared
        .bundle_note_infos
        .iter()
        .map(|note| DelegationNote {
            info: note.clone(),
            witness: witness_for(note),
        })
        .collect::<Vec<_>>();
    let lwd = DelegationLwdInputs {
        network: Network::Regtest,
        round_params,
        resolved_round_name: prepared.round_name.clone(),
        anchor_tree_state_bytes: vec![],
        branch_id_provider: prepared.branch_id_provider.clone(),
    };
    let identity = DelegationAccountIdentity {
        fvk_bytes: prepared.delegation_keys.fvk_bytes.clone(),
        seed_fingerprint: prepared.delegation_keys.seed_fingerprint,
        account_index: prepared.delegation_keys.account_index,
    };
    DelegationPipeline::new(
        Arc::clone(&db),
        FixtureNoteSource { notes },
        lwd,
        identity,
        Some(hotkey),
        crate::BundlePolicy::default(),
        None,
    )
    .unwrap()
}
