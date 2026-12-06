use super::*;
use crate::delegation_pipeline::{
    DelegationAccountIdentity, DelegationNote, DelegationNoteSource, DelegationPipeline,
};

/// A test-local source returning the fixture's notes with dummy witnesses.
///
/// This test only exercises diagnostics and proof reuse, never the real witness
/// pipeline, so it avoids a wallet and a real snapshot tree. `WalletNoteSource`
/// and historical witness generation are covered by `delegation_pipeline::tests`.
struct FixtureNoteSource {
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
use std::sync::Arc;

struct NoPirTransport;
impl pir_client::Transport for NoPirTransport {
    fn get<'a>(&'a self, _: &'a str) -> pir_client::TransportFuture<'a> {
        panic!("cached proof must not contact PIR")
    }
    fn post<'a>(&'a self, _: &'a str, _: Vec<u8>) -> pir_client::TransportFuture<'a> {
        panic!("cached proof must not contact PIR")
    }
}

#[test]
fn pipeline_cached_proof_reports_reused_at_both_boundaries() {
    let (db, round_params, hotkey, prepared) = prepared_wallet_delegation_fixture();
    let db = Arc::new(db);
    {
        let conn = db.conn();
        let witnesses: Vec<_> = prepared
            .bundle_note_infos
            .iter()
            .map(|note| crate::WitnessData {
                note_commitment: note.commitment.clone(),
                position: note.position,
                auth_path: vec![vec![0; 32]; 32],
                root: round_params.nc_root.clone(),
            })
            .collect();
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
            witness: crate::WitnessData {
                note_commitment: note.commitment.clone(),
                position: note.position,
                auth_path: vec![vec![0; 32]; 32],
                root: round_params.nc_root.clone(),
            },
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
    let pipeline = DelegationPipeline::new(
        Arc::clone(&db),
        FixtureNoteSource { notes },
        lwd,
        identity,
        Some(hotkey),
        crate::BundlePolicy::default(),
        None,
    )
    .unwrap();
    let eligibility =
        pipeline.eligibility_with_report(Some(crate::ObservabilityOptions::default()));
    assert!(eligibility.result.is_ok());
    assert_eq!(
        eligibility.observability.unwrap().outcome,
        crate::ObservationOutcome::Succeeded
    );
    let keystone =
        pipeline.keystone_request_with_report(0, Some(crate::ObservabilityOptions::default()));
    assert!(keystone.result.is_ok(), "{:?}", keystone.result);
    assert_eq!(
        keystone.observability.unwrap().outcome,
        crate::ObservationOutcome::Succeeded
    );
    {
        let conn = db.conn();
        // Seed the durable proof boundary, as in the proof-coordination fixtures.
        // This test exercises reuse and never asks the cryptographic prover to run.
        crate::storage::queries::store_proof(
            &conn,
            pipeline.round_id(),
            &db.wallet_id(),
            0,
            &[0xA1; 96],
        )
        .unwrap();
    }
    let pir = crate::pir::PirFleet::new(
        &[],
        crate::config::PirLayout {
            pir_depth: pir_types::COMPILED_PIR_LAYOUT.pir_depth as u32,
            tier0_layers: pir_types::COMPILED_PIR_LAYOUT.tier0_layers as u32,
            tier1_layers: pir_types::COMPILED_PIR_LAYOUT.tier1_layers as u32,
            poly_len: pir_types::DEFAULT_YPIR_POLY_LEN as u32,
        },
        Arc::new(NoPirTransport),
    )
    .unwrap();
    let report = pipeline.ensure_proof_with_report(
        0,
        &pir,
        &crate::types::NoopProgressReporter,
        Some(crate::ObservabilityOptions::default()),
    );
    assert_eq!(report.result.unwrap(), DelegationProofStatus::Reused);
    let diagnostics = report.observability.unwrap();
    assert_eq!(diagnostics.outcome, crate::ObservationOutcome::Reused);
    let stage = diagnostics
        .records
        .iter()
        .find(|record| record.stage.as_ref() == "delegation::ensure_proof")
        .unwrap();
    assert_eq!(stage.outcome, crate::ObservationOutcome::Reused);
    assert_eq!(stage.attribution.bundle_index, Some(0));
}
