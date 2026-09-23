//! Host-supplied wallet material for delegation bundles.

use crate::{
    delegate::{DelegationLwdInputs, PreparedDelegationBundle, PreparedDelegationReport},
    note_bundling::BundlePolicy,
    pir::PirProofSource,
    round::VotingDb,
    types::{NoteInfo, VotingError, VotingHotkey},
};

use super::WalletDbOpener;

/// The wallet-derived context required to prepare one delegation bundle.
pub struct DelegationBundleSourceRequest<'a> {
    pub lwd: &'a DelegationLwdInputs,
    pub session_json: Option<&'a str>,
    pub account_uuid: &'a str,
    pub voting_hotkey: &'a VotingHotkey,
    pub bundle_index: u32,
    pub bundle_policy: BundlePolicy,
}

/// Supplies wallet-derived delegation material to a [`DelegationPipeline`].
///
/// Implementations own wallet access. The pipeline owns round state, proof
/// persistence, signing, and submission orchestration. A host implementation
/// may obtain notes and witnesses from any wallet backend; it must not expose
/// spending keys to this crate.
pub trait DelegationBundleSource: Send + Sync {
    /// Selects notes eligible at the round snapshot from the host wallet.
    fn select_notes(
        &self,
        lwd: &DelegationLwdInputs,
        account_uuid: &str,
        observations: &crate::ObservationScope,
    ) -> Result<Vec<NoteInfo>, VotingError>;

    /// Builds the prepared bundle from current wallet data.
    fn prepare(
        &self,
        voting_db: &VotingDb,
        request: DelegationBundleSourceRequest<'_>,
        observations: &crate::ObservationScope,
    ) -> Result<PreparedDelegationBundle, VotingError>;

    /// Makes the prepared bundle ready for proving, including witness material.
    fn precompute(
        &self,
        voting_db: &VotingDb,
        prepared: &PreparedDelegationBundle,
        pir: &dyn PirProofSource,
        observations: &crate::ObservationScope,
    ) -> Result<PreparedDelegationReport, VotingError>;
}

/// The standard source backed by a `zcash_client_sqlite` wallet database.
#[derive(Clone, Debug)]
pub struct WalletDelegationBundleSource<W>(pub W);

impl<W: WalletDbOpener> WalletDelegationBundleSource<W> {
    pub fn new(wallet: W) -> Self {
        Self(wallet)
    }
}

impl<W: WalletDbOpener> DelegationBundleSource for WalletDelegationBundleSource<W> {
    fn select_notes(
        &self,
        lwd: &DelegationLwdInputs,
        account_uuid: &str,
        observations: &crate::ObservationScope,
    ) -> Result<Vec<NoteInfo>, VotingError> {
        let wallet = self.0.open_for_read()?;
        let selected = crate::selection::observe_select_notes_with_wallet_db(
            &wallet,
            lwd.network,
            account_uuid,
            lwd.round_params.snapshot_height,
            super::bundle_setup::decode_anchor_tree_state(&lwd.anchor_tree_state_bytes)?,
            observations,
        )?;
        Ok(selected.voting_note_infos())
    }

    fn prepare(
        &self,
        voting_db: &VotingDb,
        request: DelegationBundleSourceRequest<'_>,
        observations: &crate::ObservationScope,
    ) -> Result<PreparedDelegationBundle, VotingError> {
        let wallet = self.0.open_for_read()?;
        crate::delegate::observe_prepare_delegation_bundle(
            voting_db,
            &wallet,
            crate::delegate::PrepareDelegationBundleParams {
                lwd: request.lwd.clone(),
                session_json: request.session_json,
                account_uuid: request.account_uuid,
                voting_hotkey: request.voting_hotkey,
                bundle_index: request.bundle_index,
                bundle_policy: request.bundle_policy,
            },
            observations,
        )
    }

    fn precompute(
        &self,
        voting_db: &VotingDb,
        prepared: &PreparedDelegationBundle,
        pir: &dyn PirProofSource,
        observations: &crate::ObservationScope,
    ) -> Result<PreparedDelegationReport, VotingError> {
        let wallet = self.0.open_for_read()?;
        prepared.observe_precompute(voting_db, &wallet, pir, observations)
    }
}
