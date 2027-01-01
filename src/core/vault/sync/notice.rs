//! Format-1 recognition of a 184-byte `CFSSTOP\n` stop notice (`FORMAT.md §6.5`).
//! This never activates another writer and never acts on a notice before
//! reconstructing Format-1 authority and the admitted anchor chain.
use super::*;

impl Vault {
    /// Verify a store notice against the certified signer set at the stated height.
    /// Missing history cannot authorize a permanent barrier or allow a publication.
    pub fn observe_format_notice(&self, wire: &[u8]) -> Result<()> {
        self.check_notice_evidence(wire, None, false)
    }

    /// Resolve missing local history from a separately verified portable checkpoint.
    pub fn observe_archived_format_notice(&self, wire: &[u8], head: [u8; 32]) -> Result<()> {
        let staged = self.verified_staged_checkpoint(head)?;
        self.check_notice_evidence(wire, Some(&staged.chain), false)
    }

    /// Whether `wire` is a syntactically valid, outer-signature-valid Format-1
    /// `CFSSTOP\n` for this vault requiring a higher format whose `height` is
    /// not yet present in the local `anchor_archive`. Never persists a barrier.
    #[cfg(feature = "sync")]
    pub(crate) fn format_notice_needs_remote_anchor(&self, wire: &[u8]) -> Result<bool> {
        use crate::core::format::signed_header::{
            SIGNATURE_BYTES_ED25519, STOP_NOTICE_BYTES, parse_stop_notice,
        };
        use crate::core::helpers::try_bytes_into;
        const SIGNED_LEN: usize = STOP_NOTICE_BYTES - SIGNATURE_BYTES_ED25519;
        let Ok(parsed) = parse_stop_notice(wire) else {
            return Ok(false);
        };
        if parsed.required_format <= crate::core::wire::LOCAL_MAX_FORMAT {
            return Ok(false);
        }
        let Ok(sig) = try_bytes_into(&wire[SIGNED_LEN..]) else {
            return Ok(false);
        };
        if crate::core::crypto::verify_device_signature(
            &parsed.prefix.signer,
            &wire[..SIGNED_LEN],
            &sig,
        )
        .is_err()
        {
            return Ok(false);
        }
        let inner = self.lock_inner()?;
        if parsed.vault_id != inner.vault_id {
            return Ok(false);
        }
        let tx = inner.db.read()?;
        Ok(crate::core::storage::anchor_archive::at_height(&tx, parsed.prefix.sequence)?.is_none())
    }

    /// An unverified, future-format/algorithm, high-height, mismatched-anchor,
    /// non-upgrade-anchor, or non-voter `u/` notice is silently skipped and
    /// never aborts sync or persists a `FormatBlock` (`FORMAT.md §6.5, §10`).
    #[cfg(feature = "sync")]
    pub(crate) fn check_store_notice(&self, wire: &[u8], head: Option<[u8; 32]>) -> Result<()> {
        let staged = head
            .map(|id| self.verified_staged_checkpoint(id))
            .transpose()?;
        self.check_notice_evidence(wire, staged.as_ref().map(|head| &head.chain), true)
    }

    /// Verify a store `u/` notice directly against an archive-only verified
    /// `ArchivedChain` (requiring no `catalogue_root`, `i/`, or `p/`).
    #[cfg(feature = "sync")]
    pub(crate) fn check_store_notice_against_chain(
        &self,
        wire: &[u8],
        chain: &crate::core::storage::anchor_archive::ArchivedChain,
    ) -> Result<()> {
        self.check_notice_evidence(wire, Some(chain), true)
    }

    fn check_notice_evidence(
        &self,
        wire: &[u8],
        archived: Option<&crate::core::storage::anchor_archive::ArchivedChain>,
        skip_nonvoter: bool,
    ) -> Result<()> {
        use crate::core::format::signed_header::{
            SIGNATURE_BYTES_ED25519, STOP_NOTICE_BYTES, parse_stop_notice,
        };
        use crate::core::helpers::try_bytes_into;
        const SIGNED_LEN: usize = STOP_NOTICE_BYTES - SIGNATURE_BYTES_ED25519;
        let parsed = match parse_stop_notice(wire) {
            Ok(parsed) => parsed,
            Err(Error::Unsupported(_) | Error::Corrupted(_)) if skip_nonvoter => return Ok(()),
            Err(error) => return Err(error),
        };
        let height = parsed.prefix.sequence;
        let anchor = parsed.candidate_hash;
        let author = parsed.prefix.signer;
        let required = parsed.required_format;
        let sig = match try_bytes_into(&wire[SIGNED_LEN..]) {
            Ok(sig) => sig,
            Err(_) if skip_nonvoter => return Ok(()),
            Err(error) => return Err(error),
        };
        if let Err(error) =
            crate::core::crypto::verify_device_signature(&author, &wire[..SIGNED_LEN], &sig)
        {
            if skip_nonvoter {
                tracing::warn!(
                    ?author,
                    height,
                    "Ignoring format notice with invalid signature"
                );
                return Ok(());
            }
            return Err(error);
        }
        let mut inner = self.lock_inner()?;
        if parsed.vault_id != inner.vault_id {
            if skip_nonvoter {
                return Ok(());
            }
            return Err(Error::Corrupted("Foreign format notice".into()));
        }
        if required <= crate::core::wire::LOCAL_MAX_FORMAT {
            return Ok(());
        }
        let seq = {
            let tx = inner.db.read()?;
            let local = crate::core::storage::anchor_archive::at_height(&tx, height)?;
            let proof = if let Some(row) = &local {
                &row.proof
            } else if let Some(chain) = archived {
                chain.local_prefix_height(&tx)?;
                match chain.proof_at_height(height) {
                    Some(proof) => proof,
                    None if skip_nonvoter => {
                        tracing::warn!(
                            ?author,
                            height,
                            "Ignoring format notice above verified anchor chain"
                        );
                        return Ok(());
                    }
                    None => {
                        return Err(Error::not_found(
                            "Format notice height not in retained snapshot",
                        ));
                    }
                }
            } else if skip_nonvoter {
                tracing::warn!(
                    ?author,
                    height,
                    "Ignoring format notice above verified anchor chain"
                );
                return Ok(());
            } else {
                return Err(Error::not_found(
                    "Format notice needs its verified anchor history",
                ));
            };
            if proof.candidate.height != height || proof.candidate.hash()? != anchor {
                if skip_nonvoter {
                    tracing::warn!(?author, height, "Ignoring unconfirmed format notice");
                    return Ok(());
                }
                return Err(Error::not_found("Format notice needs its exact anchor"));
            }
            if proof.candidate.upgrade_to_format != required {
                if skip_nonvoter {
                    tracing::warn!(
                        ?author,
                        height,
                        required,
                        approved = proof.candidate.upgrade_to_format,
                        "Ignoring format notice whose anchor did not approve this target format"
                    );
                    return Ok(());
                }
                return Err(Error::PermissionDenied(
                    "Format notice anchor did not approve this target format".into(),
                ));
            }
            if !proof.votes.iter().any(|(id, _)| *id == author) {
                if skip_nonvoter {
                    tracing::warn!(?author, height, "Ignoring format notice from a non-voter");
                    return Ok(());
                }
                return Err(Error::PermissionDenied(
                    "Format notice lacks historical signing authority".into(),
                ));
            }
            match proof
                .candidate
                .frontier
                .iter()
                .find(|tip| tip.device == author)
                .map(|tip| tip.seq)
            {
                Some(seq) => seq,
                None if skip_nonvoter => {
                    tracing::warn!(
                        ?author,
                        height,
                        "Ignoring format notice missing author frontier"
                    );
                    return Ok(());
                }
                None => return Err(Error::not_found("Missing notice author frontier")),
            }
        };
        inner.record_format_stop(author, seq, required, anchor, wire)
    }

    /// Whether this device's own anchor chain contains `anchor` (or it is genesis).
    #[cfg(feature = "sync")]
    pub(crate) fn finality_anchor_admitted(&self, anchor: [u8; 32]) -> Result<bool> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        Ok(anchor == inner.trust_anchor.genesis_hash
            || crate::core::storage::anchor_archive::frontier_for_anchor(&tx, anchor).is_ok())
    }

    /// Record the same barrier as a stop notice when a separately verified
    /// `chain`, archived by `manifest`, ends in an upgrade anchor. The chain must
    /// contain every anchor in `included` and extend the admitted chain.
    #[cfg(feature = "sync")]
    pub(crate) fn stop_at_archived_upgrade(
        &self,
        chain: &crate::core::storage::anchor_archive::ArchivedChain,
        manifest: &[u8],
        included: &[[u8; 32]],
    ) -> Result<()> {
        let Some(proof) = chain.proof_at_height(chain.head_height()) else {
            return Ok(());
        };
        let candidate = &proof.candidate;
        if candidate.upgrade_to_format <= crate::core::wire::LOCAL_MAX_FORMAT
            || included
                .iter()
                .any(|id| chain.proven_candidate(*id).is_err())
        {
            return Ok(());
        }
        let mut inner = self.lock_inner()?;
        match chain.local_prefix_height(&inner.db.read()?) {
            Ok(_) => {}
            Err(Error::Corrupted(_)) => return Ok(()),
            Err(error) => return Err(error),
        }
        // Any certifying voter stands for the signer of the missing notice.
        let voter = candidate
            .frontier
            .iter()
            .find(|tip| proof.votes.iter().any(|(id, _)| *id == tip.device))
            .ok_or_else(|| Error::not_found("Missing upgrade voter frontier"))?;
        inner.record_format_stop(
            voter.device,
            voter.seq,
            candidate.upgrade_to_format,
            candidate.hash()?,
            manifest,
        )
    }
}

impl VaultInner {
    /// Persist the barrier after `author`'s position `seq` at the upgrade `anchor`,
    /// then report it. `evidence` is the signed object that proved the stop.
    fn record_format_stop(
        &mut self,
        author: DeviceId,
        seq: u64,
        required: u32,
        anchor: [u8; 32],
        evidence: &[u8],
    ) -> Result<()> {
        // Do not replace an earlier segment barrier with a later one.
        let old = self.format_blocks.get(&author);
        let block = FormatBlock {
            device: author,
            blocked_seq: old.map_or(seq.saturating_add(1), |b| {
                b.blocked_seq.min(seq.saturating_add(1))
            }),
            format: old.map_or(required, |b| b.format.max(required)),
            segment_hash: *blake3::hash(evidence).as_bytes(),
        };
        let next_stop = self
            .format_stop_required
            .map_or(required, |current| current.max(required));
        let tx = self.db.write()?;
        tx.put_sealed(Table::Settings, &format_block_key(&author), &block)?;
        tx.put_sealed(Table::Settings, FORMAT_STOP_KEY, &next_stop)?;
        crate::core::vault::checkpoint_publication::finality_plans::record_upgrade_guardrail_anchor(
            &tx, anchor,
        )?;
        tx.commit()?;
        self.format_blocks.insert(author, block);
        self.format_stop_required = Some(next_stop);
        self.check_publication_format()
    }
}
