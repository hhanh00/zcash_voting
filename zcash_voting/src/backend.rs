//! Selected wallet and proving crates.
//!
//! Upstream routed these through the `zakura-wallet-lib` facade, which selects
//! a wallet family by feature. Its `lrz` feature also pulls
//! `zcash_client_sqlite` unconditionally, and the ZSA branch of librustzcash
//! does not keep that crate compiling. zkool never uses the wallet-database
//! path -- it supplies notes and witnesses from its own storage -- so this
//! fork names the librustzcash crates directly and drops the facade.
//!
//! Only the `lrz` family is supported here.

pub use voting_crypto_deps::{halo2_gadgets, halo2_proofs, pasta_curves};
pub use {orchard, pczt, zcash_client_backend, zcash_client_sqlite, zcash_keys, zcash_primitives};
