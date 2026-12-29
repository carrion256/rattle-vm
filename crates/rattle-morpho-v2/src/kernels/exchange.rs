use crate::types::VaultResult;
use crate::u256::U256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rounding {
    Down,
    Up,
}

pub fn convert(
    amount: U256,
    numerator: U256,
    denominator: U256,
    rounding: Rounding,
) -> VaultResult<U256> {
    match rounding {
        Rounding::Down => amount.mul_div_down(numerator, denominator),
        Rounding::Up => amount.mul_div_up(numerator, denominator),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn convert_honors_rounding_and_zero_denominator() {
        assert_eq!(
            convert(U256::ONE, U256::ONE, U256::from_u64(2), Rounding::Down).unwrap(),
            U256::ZERO
        );
        assert_eq!(
            convert(U256::ONE, U256::ONE, U256::from_u64(2), Rounding::Up).unwrap(),
            U256::ONE
        );
        assert!(convert(U256::ONE, U256::ONE, U256::ZERO, Rounding::Down).is_err());
    }
}
