//! Logical count of referenced ciphertext absent from the observed cache.

#[cfg(test)]
pub(in crate::core) fn count_missing(
    tx: &impl super::metadata_store::TxRead,
) -> crate::core::Result<u64> {
    use super::{metadata_store::Table, unit_index::UnitRow};
    use crate::core::wire::WireValue;
    let mut count = 0;
    tx.visit_raw(Table::UnitIndex, &[], None, |_, value| {
        let row = UnitRow::decode_wire(value)?;
        count += u64::from(row.reference_count != 0 && !row.cache_present);
        Ok(())
    })?;
    Ok(count)
}
