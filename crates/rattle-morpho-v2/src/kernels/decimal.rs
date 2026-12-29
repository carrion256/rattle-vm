use crate::u256::U256;

pub const NORMALIZED_DECIMALS: u8 = 18;

pub const fn offset(decimals: u8) -> u8 {
    NORMALIZED_DECIMALS.saturating_sub(decimals)
}

pub const fn normalized_precision(decimals: u8) -> u8 {
    if decimals < NORMALIZED_DECIMALS {
        NORMALIZED_DECIMALS
    } else {
        decimals
    }
}

pub const fn scale_factor(decimals: u8) -> U256 {
    U256::from_u64(10u64.pow(offset(decimals) as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_precision_and_scale_cover_both_boundaries() {
        assert_eq!(offset(6), 12);
        assert_eq!(offset(18), 0);
        assert_eq!(offset(u8::MAX), 0);
        assert_eq!(normalized_precision(6), 18);
        assert_eq!(normalized_precision(u8::MAX), u8::MAX);
        assert_eq!(scale_factor(6), U256::from_u64(1_000_000_000_000));
        assert_eq!(scale_factor(18), U256::ONE);
    }
}
