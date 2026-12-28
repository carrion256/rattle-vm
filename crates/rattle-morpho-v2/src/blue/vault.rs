//! Two trusted user slots and one Blue market. The position tracks the vault
//! supplier and a separate borrower's debt and collateral in disjoint fields.
//! See examples/morpho_blue/README.md for settlement and custody assumptions.

use super::{Action, Amount, Market, Position, Totals, VaultError, VaultResult, U256};

#[derive(Clone, Copy, Debug)]
pub enum Order {
    Deposit(U256),
    Withdraw(U256),
    Redeem(U256),
    Mint(U256),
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

    /// Supply deposits and mints; source every payout from Blue before committing.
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
            Order::Mint(n) => (Action::Supply, n.mul_div_up(a, s)?, n),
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
mod tests;
