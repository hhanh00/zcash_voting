//! Host-supplied wallet facts for delegation bundles.
//!
//! The host owns wallet storage. It supplies the notes spendable at the round
//! snapshot and each note's Merkle witness as one paired value, so there is no
//! parallel-vector desync or inferred join key. Everything else about the round
//! (bundle layout, eligibility, delegation identity, proofs) stays inside this
//! crate.

use crate::types::{Network, NoteInfo, VotingError, WitnessData};

/// One eligible note together with its snapshot-rooted Merkle witness.
#[derive(Clone)]
pub struct DelegationNote {
    pub info: NoteInfo,
    pub witness: WitnessData,
}

/// Primitive account identity material the host already holds.
///
/// The pipeline turns these into the crate-internal delegation keys with the
/// authenticated round hotkey. The keys never cross back to the host.
#[derive(Clone, Debug)]
pub struct DelegationAccountIdentity {
    /// Orchard full viewing key bytes for the account that owns the notes.
    pub fvk_bytes: Vec<u8>,
    /// ZIP-32 seed fingerprint of the wallet owning the account.
    pub seed_fingerprint: [u8; 32],
    /// ZIP-32 account index.
    pub account_index: u32,
}

impl DelegationAccountIdentity {
    /// Reads primitive identity material for one account from a wallet DB.
    ///
    /// Hosts with their own storage build this themselves. `WalletDb`-backed
    /// hosts, including the crate's tests and tooling, can use this helper.
    pub fn from_wallet<C, P, CL, R>(
        wallet_db: &crate::backend::zcash_client_sqlite::WalletDb<C, P, CL, R>,
        account_uuid: &str,
    ) -> Result<Self, VotingError>
    where
        C: std::borrow::Borrow<rusqlite::Connection>,
        P: zcash_protocol::consensus::Parameters,
    {
        let account = crate::delegate::observe_load_account_keys(
            wallet_db,
            account_uuid,
            &crate::ObservationScope::disabled(),
        )?;
        Ok(Self {
            fvk_bytes: account.orchard_fvk_bytes.to_vec(),
            seed_fingerprint: account.seed_fingerprint,
            account_index: account.account_index,
        })
    }
}

/// Supplies wallet-derived delegation facts to a [`DelegationPipeline`](super::DelegationPipeline).
///
/// `snapshot_height` is a finalized height, so it determines the round's
/// Ironwood commitment-tree root. An implementation returns every note it can
/// witness at that snapshot, each paired with its witness. A note without a
/// witness is corrupted wallet data and must be reported as an error rather
/// than dropped or emitted unpaired.
///
/// The source does not decide voting eligibility or bundle policy: it returns
/// every witnessable note and the pipeline applies denomination and
/// `BundlePolicy` rules.
pub trait DelegationNoteSource: Send + Sync {
    fn notes_and_witnesses(&self, snapshot_height: u64)
        -> Result<Vec<DelegationNote>, VotingError>;
}

impl<T: DelegationNoteSource + ?Sized> DelegationNoteSource for std::sync::Arc<T> {
    fn notes_and_witnesses(
        &self,
        snapshot_height: u64,
    ) -> Result<Vec<DelegationNote>, VotingError> {
        (**self).notes_and_witnesses(snapshot_height)
    }
}

/// The standard source backed by a `zcash_client_sqlite` wallet database.
///
/// It composes the crate's existing selection and witness-generation helpers:
/// `select_notes_with_wallet_db` for the snapshot-eligible notes, then the
/// wallet's historical Ironwood witness generation rooted at the same anchor
/// tree state. Nothing here modifies those helpers.
pub struct WalletNoteSource<W> {
    wallet: W,
    network: Network,
    account_uuid: String,
    anchor_tree_state: zcash_client_backend::proto::service::TreeState,
}

impl<W> WalletNoteSource<W> {
    /// Binds a wallet opener to one account and one round snapshot anchor.
    ///
    /// The anchor tree state is the host's fetched lightwalletd tree state for
    /// the round snapshot; it carries the Ironwood frontier the witnesses are
    /// rooted at.
    pub fn new(
        wallet: W,
        network: Network,
        account_uuid: impl Into<String>,
        anchor_tree_state: zcash_client_backend::proto::service::TreeState,
    ) -> Self {
        Self {
            wallet,
            network,
            account_uuid: account_uuid.into(),
            anchor_tree_state,
        }
    }

    /// Binds a wallet opener using encoded lightwalletd tree state bytes.
    pub fn from_anchor_tree_state_bytes(
        wallet: W,
        network: Network,
        account_uuid: impl Into<String>,
        anchor_tree_state_bytes: &[u8],
    ) -> Result<Self, VotingError> {
        use prost::Message as _;
        let anchor_tree_state =
            zcash_client_backend::proto::service::TreeState::decode(anchor_tree_state_bytes)
                .map_err(|e| VotingError::InvalidInput {
                    message: format!("delegation anchor tree state bytes do not decode: {e}"),
                })?;
        Ok(Self::new(wallet, network, account_uuid, anchor_tree_state))
    }
}

impl<W: super::WalletDbOpener> DelegationNoteSource for WalletNoteSource<W> {
    fn notes_and_witnesses(
        &self,
        snapshot_height: u64,
    ) -> Result<Vec<DelegationNote>, VotingError> {
        use voting_crypto_deps::incrementalmerkletree::Position;
        use zcash_protocol::consensus::BlockHeight;

        let wallet = self.wallet.open_for_read()?;
        let selected = crate::selection::select_notes_with_wallet_db(
            &wallet,
            self.network,
            &self.account_uuid,
            snapshot_height,
            self.anchor_tree_state.clone(),
        )?;
        let notes = selected.voting_note_infos();

        let tree =
            selected
                .anchor_tree_state
                .ironwood_tree()
                .map_err(|e| VotingError::InvalidInput {
                    message: format!("failed to parse Ironwood tree from anchor tree state: {e}"),
                })?;
        let root = tree.root().to_bytes().to_vec();
        let frontier = tree
            .to_frontier()
            .take()
            .ok_or_else(|| VotingError::InvalidInput {
                message: "empty Ironwood frontier at snapshot height".to_string(),
            })?;

        let height = u32::try_from(snapshot_height).map_err(|_| VotingError::InvalidInput {
            message: format!("snapshot_height {snapshot_height} does not fit in u32"),
        })?;
        let positions: Vec<Position> = notes
            .iter()
            .map(|note| Position::from(note.position))
            .collect();
        let paths = wallet
            .generate_ironwood_witnesses_at_historical_height(
                &positions,
                frontier,
                BlockHeight::from_u32(height),
            )
            .map_err(|e| VotingError::Internal {
                message: format!("generate_ironwood_witnesses_at_historical_height failed: {e}"),
            })?;

        if paths.len() != notes.len() {
            return Err(VotingError::Internal {
                message: format!(
                    "generated {} Merkle paths for {} voting notes",
                    paths.len(),
                    notes.len()
                ),
            });
        }

        Ok(notes
            .into_iter()
            .zip(paths)
            .map(|(info, path)| {
                let witness = WitnessData {
                    note_commitment: info.commitment.clone(),
                    position: info.position,
                    root: root.clone(),
                    auth_path: path
                        .path_elems()
                        .iter()
                        .map(|hash| hash.to_bytes().to_vec())
                        .collect(),
                };
                DelegationNote { info, witness }
            })
            .collect())
    }
}
