//! Successor participation is derived from original causal management inputs.
use super::*;

impl MembershipView {
    pub(super) fn is_dormancy_return(&self, event: &AuthorityEvent) -> bool {
        matches!(&event.record, IndexRecord::MemberActive)
            && self.is_authorized(&event.device, event.seq)
    }

    pub(super) fn accepts_dormancy_declaration(
        &self,
        event: &AuthorityEvent,
        value: &super::super::finality::MemberDormant,
    ) -> bool {
        self.is_authorized(&event.device, event.seq)
            && self.is_member(&value.device)
            && (event.device == value.device || self.management_at(event))
            && value.validate_shape().is_ok()
            && value.deadline().is_ok()
    }

    pub(super) fn apply_dormancy<'a>(
        &mut self,
        anchor: &TrustAnchor,
        originals: impl Iterator<Item = &'a AuthorityEvent> + Clone,
        events: &[&AuthorityEvent],
        ignored: &BTreeSet<(DeviceId, u64)>,
    ) -> Result<()> {
        self.dormant.clear();
        let mut returns: BTreeMap<DeviceId, Vec<&AuthorityEvent>> = BTreeMap::new();
        let mut policies = None;
        for event in events {
            if self.is_dormancy_return(event) {
                returns.entry(event.device).or_default().push(event);
            }
        }
        for event in events {
            let IndexRecord::MemberDormant(value) = &event.record else {
                continue;
            };
            if !self.accepts_dormancy_declaration(event, value)
                || returns
                    .get(&value.device)
                    .is_some_and(|active| active.iter().any(|active| event.precedes(active)))
            {
                continue;
            }
            // Later authority rollback cannot rewrite the policy observed by
            // the declarer. Keep ignored carriers in the historical input so
            // the original permission counters still close.
            let policies = policies.get_or_insert_with(|| {
                originals
                    .clone()
                    .filter(|prior| matches!(prior.record, IndexRecord::VaultPolicy(_)))
                    .collect::<Vec<_>>()
            });
            let policy = if policies.iter().any(|prior| prior.precedes(event)) {
                let past = originals
                    .clone()
                    .filter(|prior| prior.precedes(event))
                    .cloned()
                    .collect::<Vec<_>>();
                Self::rebuild_effects(anchor, &past, ignored, false)?
                    .vault_policy
                    .offline_member_max_ms
            } else {
                super::super::VaultPolicy::default().offline_member_max_ms
            };
            if value.offline_member_max_ms == policy {
                self.dormant.insert(value.device, (*event).clone());
            }
        }
        Ok(())
    }
    /// Whether a member participates in the successor configuration at this cut.
    /// Ordinary publication authority and preceding finality obligations are separate.
    pub fn is_finality_active(&self, device: &DeviceId) -> bool {
        self.is_authorized(device, u64::MAX) && !self.dormant.contains_key(device)
    }
}
