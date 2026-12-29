use crate::types::VaultResult;
use crate::u256::U256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CappedAccrual {
    pub new_amount: U256,
    pub accrued_amount: U256,
}

/// Measures an increase while limiting growth by elapsed time and a WAD rate.
pub fn cap_rate_growth(
    current_amount: U256,
    measured_amount: U256,
    elapsed: u64,
    max_rate_per_second: U256,
) -> VaultResult<CappedAccrual> {
    let max_increase = periodic_amount(current_amount, elapsed, max_rate_per_second)?;
    let limit = current_amount.checked_add(max_increase)?;
    let new_amount = measured_amount.min(limit);
    Ok(CappedAccrual {
        new_amount,
        accrued_amount: new_amount.zero_floor_sub(current_amount),
    })
}

pub fn proportional_amount(amount: U256, rate: U256) -> VaultResult<U256> {
    amount.mul_div_down(rate, U256::WAD)
}

pub fn periodic_amount(amount: U256, elapsed: u64, rate_per_second: U256) -> VaultResult<U256> {
    amount
        .checked_mul(U256::from_u64(elapsed))?
        .mul_div_down(rate_per_second, U256::WAD)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_growth_and_reports_accrued_amount() {
        let result = cap_rate_growth(
            U256::from_u64(100),
            U256::from_u64(200),
            2,
            U256::from_u64(250_000_000_000_000_000),
        )
        .unwrap();
        assert_eq!(result.new_amount, U256::from_u64(150));
        assert_eq!(result.accrued_amount, U256::from_u64(50));
        assert_eq!(
            proportional_amount(U256::ONE, U256::from_u64(500_000_000_000_000_000)).unwrap(),
            U256::ZERO
        );
        assert_eq!(
            periodic_amount(U256::ONE, 2, U256::from_u64(500_000_000_000_000_000)).unwrap(),
            U256::ONE
        );
    }
}
