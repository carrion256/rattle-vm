//! Two trusted user slots and one Blue market. The position tracks the vault
//! supplier and a separate borrower's debt and collateral in disjoint fields.
//! See examples/morpho_blue/README.md for settlement and custody assumptions.

use super::{Action, Amount, Market, Position, Totals, VaultError, VaultResult, U256};

#[derive(Clone, Copy, Debug)]
pub enum Order {
    Deposit(U256),
    Withdraw(U256),
    Redeem(U256),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Vault {
    pub market: Market,
    pub position: Position,
    pub balances: [U256; 2],
}

impl Vault {
    /// Price only the vault's own Blue shares, never the fee recipient's.
    pub fn invested(&self) -> VaultResult<U256> {
        Ok(self
            .market
            .supply
            .quote(Amount::Shares(self.position.supply_shares), true)?
            .assets)
    }

    /// Supply every deposit; source every payout from Blue before committing.
    /// Returns vault assets and vault shares (not Blue shares).
    pub fn execute(
        &mut self,
        user: usize,
        order: Order,
        now: u64,
        rate: U256,
    ) -> VaultResult<Totals> {
        let mut next = *self;
        next.market.accrue_interest(now, rate)?;
        let a = next.invested()?.checked_add(U256::ONE)?;
        let s = next.balances[0]
            .checked_add(next.balances[1])?
            .checked_add(U256::ONE)?;
        let (action, assets, shares) = match order {
            Order::Deposit(n) => (Action::Supply, n, n.mul_div_down(s, a)?),
            Order::Withdraw(n) => (Action::Withdraw, n, n.mul_div_up(s, a)?),
            Order::Redeem(n) => (Action::Withdraw, n.mul_div_down(a, s)?, n),
        };
        if assets.is_zero() || shares.is_zero() {
            return Err(VaultError::InvalidInput);
        }
        let balance = next
            .balances
            .get_mut(user)
            .ok_or(VaultError::InvalidInput)?;
        *balance = match action {
            Action::Supply => balance.checked_add(shares)?,
            _ => balance.checked_sub(shares)?,
        };
        let moved = next.market.apply(
            &mut next.position,
            action,
            Amount::Assets(assets),
            now,
            rate,
        )?;
        if moved.shares.is_zero() {
            return Err(VaultError::InvalidInput);
        }
        *self = next;
        Ok(Totals { assets, shares })
    }
}

#[cfg(test)]
mod tests {
    use super::{Order::*, *};
    use crate::blue::PRICE_SCALE;

    fn n(x: u64) -> U256 {
        x.into()
    }

    #[test]
    fn claim_excludes_fee_shares_and_prices_both_users_after_accrual() {
        let mut v = Vault::default();
        v.market.price = PRICE_SCALE;
        v.market.lltv = n(800_000_000_000_000_000);
        v.market.fee_wad = n(100_000_000_000_000_000);
        v.position.collateral = n(10_000);
        let rate = n(10_000_000_000_000_000);
        v.execute(0, Deposit(n(10_000)), 1, rate).unwrap();
        v.market
            .apply(
                &mut v.position,
                Action::Borrow,
                Amount::Assets(n(8000)),
                1,
                rate,
            )
            .unwrap();
        let before = v;
        // Alice owns enough shares, but the borrower holds the cash.
        assert!(v.execute(0, Withdraw(n(3000)), 11, rate).is_err());
        assert_eq!(v, before);
        assert_eq!(
            v.execute(1, Deposit(n(1000)), 11, rate).unwrap().shares,
            n(929)
        );
        assert_eq!(v.market.supply.assets, n(11_841));
        assert!(v.market.fee_shares > U256::ZERO);
        assert!(v.invested().unwrap() < v.market.supply.assets);
        assert_eq!(
            v.execute(0, Withdraw(n(100)), 11, rate).unwrap().shares,
            n(93)
        );
        assert_eq!(
            v.execute(1, Redeem(n(100)), 11, rate).unwrap().assets,
            n(107)
        );
        assert_eq!(v.balances, [n(9907), n(829)]);
        let before = v;
        for (user, order) in [
            (1, Redeem(n(830))),
            (0, Deposit(n(1))),
            (2, Withdraw(n(10))),
        ] {
            assert!(v.execute(user, order, 12, rate).is_err());
            assert_eq!(v, before);
        }
    }

    #[test]
    fn wide_deposit_and_overflow_rollback() {
        let mut v = Vault::default();
        let mut bytes = [0; 32];
        bytes[6] = 1;
        let wide = U256::from_be_bytes(bytes);
        v.execute(1, Deposit(wide), 0, U256::ZERO).unwrap();
        assert_eq!(v.invested(), Ok(wide));
        let before = v;
        assert!(v.execute(0, Deposit(U256::MAX), 1, U256::ZERO).is_err());
        assert_eq!(v, before);
        assert_eq!(
            v.execute(1, Redeem(wide), 0, U256::ZERO).unwrap().assets,
            wide
        );
        assert_eq!(v, Vault::default());
    }
}
