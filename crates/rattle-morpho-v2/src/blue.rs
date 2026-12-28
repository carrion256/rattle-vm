//! Morpho Blue market accounting. The caller supplies the pre-action IRM rate,
//! authenticated position, timestamp, market LLTV and current oracle price.
//! See examples/morpho_blue/README.md for scope and upstream rounding rules.

use crate::types::{VaultError, VaultResult};
use crate::u256::U256;

const VIRTUAL_SHARES: U256 = U256::from_u64(1_000_000);
pub const PRICE_SCALE: U256 = U256::from_u128(10u128.pow(36));
const MAX_FEE: U256 = U256::from_u64(250_000_000_000_000_000);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub assets: U256,
    pub shares: U256,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Position {
    pub supply_shares: U256,
    pub borrow_shares: U256,
    pub collateral: U256,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Market {
    pub supply: Totals,
    pub borrow: Totals,
    pub last_update: u64,
    pub price: U256,
    pub lltv: U256,
    pub fee_wad: U256,
    /// Supply shares held separately for the fee recipient.
    pub fee_shares: U256,
}

#[derive(Clone, Copy, Debug)]
pub enum Amount {
    Assets(U256),
    Shares(U256),
}

#[derive(Clone, Copy, Debug)]
pub enum Action {
    Supply,
    Withdraw,
    Borrow,
    Repay,
}

#[derive(Clone, Copy, Debug)]
pub enum Liquidate {
    Seize(U256),
    RepayShares(U256),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settlement {
    pub repaid: Totals,
    pub seized: U256,
    pub bad_debt: U256,
}

impl Totals {
    fn quote(self, amount: Amount, shares_up: bool) -> VaultResult<Self> {
        let a = self.assets.checked_add(U256::ONE)?;
        let s = self.shares.checked_add(VIRTUAL_SHARES)?;
        match amount {
            Amount::Assets(assets) => Ok(Self {
                assets,
                shares: if shares_up {
                    assets.mul_div_up(s, a)?
                } else {
                    assets.mul_div_down(s, a)?
                },
            }),
            Amount::Shares(shares) => Ok(Self {
                shares,
                assets: if shares_up {
                    shares.mul_div_down(a, s)?
                } else {
                    shares.mul_div_up(a, s)?
                },
            }),
        }
    }
}

// Floor each term separately, including the second term used by the third.
fn compounded(rate: U256, elapsed: u64) -> VaultResult<U256> {
    let first = rate.checked_mul(U256::from_u64(elapsed))?;
    let second = first.mul_div_down(first, U256::from_u64(2_000_000_000_000_000_000))?;
    let third = second.mul_div_down(first, U256::from_u64(3_000_000_000_000_000_000))?;
    first.checked_add(second)?.checked_add(third)
}

impl Market {
    /// Accrue at the per-second WAD rate. Return interest credited to both books.
    pub fn accrue_interest(&mut self, now: u64, rate: U256) -> VaultResult<U256> {
        let elapsed = now
            .checked_sub(self.last_update)
            .ok_or(VaultError::InvalidInput)?;
        if self.fee_wad > MAX_FEE {
            return Err(VaultError::FeeTooHigh);
        }
        if elapsed == 0 {
            return Ok(U256::ZERO);
        }
        let mut next = *self;
        next.last_update = now;
        let interest = self
            .borrow
            .assets
            .mul_div_down(compounded(rate, elapsed)?, U256::WAD)?;
        next.borrow.assets = self.borrow.assets.checked_add(interest)?;
        next.supply.assets = self.supply.assets.checked_add(interest)?;
        let fee = interest.mul_div_down(self.fee_wad, U256::WAD)?;
        if !fee.is_zero() {
            // Price the mint against post-interest supply net of the fee.
            let net = next.supply.assets.checked_sub(fee)?;
            let minted = fee.mul_div_down(
                self.supply.shares.checked_add(VIRTUAL_SHARES)?,
                net.checked_add(U256::ONE)?,
            )?;
            next.fee_shares = self.fee_shares.checked_add(minted)?;
            next.supply.shares = self.supply.shares.checked_add(minted)?;
        }
        *self = next;
        Ok(interest)
    }

    /// Check the accrued position. Reject missing prices rather than permit free seizure.
    pub fn healthy(&self, p: &Position) -> VaultResult<bool> {
        if self.price.is_zero() || self.lltv >= U256::WAD {
            return Err(VaultError::InvalidInput);
        }
        if p.borrow_shares.is_zero() {
            return Ok(true);
        }
        let debt = self
            .borrow
            .quote(Amount::Shares(p.borrow_shares), false)?
            .assets;
        let value = p.collateral.mul_div_down(self.price, PRICE_SCALE)?;
        Ok(debt <= value.mul_div_down(self.lltv, U256::WAD)?)
    }

    pub fn withdraw_collateral(
        &mut self,
        p: &mut Position,
        amount: U256,
        now: u64,
        rate: U256,
    ) -> VaultResult<()> {
        let mut next = *self;
        next.accrue_interest(now, rate)?;
        if amount.is_zero() || !next.healthy(p)? {
            return Err(VaultError::InvalidInput);
        }
        let after = Position {
            collateral: p.collateral.checked_sub(amount)?,
            ..*p
        };
        if !next.healthy(&after)? {
            return Err(VaultError::InsufficientBalance);
        }
        *self = next;
        *p = after;
        Ok(())
    }

    fn incentive(&self) -> VaultResult<U256> {
        let discount = U256::WAD
            .checked_sub(self.lltv)?
            .mul_div_down(U256::from_u64(3), U256::from_u64(10))?;
        let factor = U256::WAD.mul_div_down(U256::WAD, U256::WAD.checked_sub(discount)?)?;
        Ok(factor.min(U256::from_u64(1_150_000_000_000_000_000)))
    }

    pub fn liquidate(
        &mut self,
        p: &mut Position,
        request: Liquidate,
        now: u64,
        rate: U256,
    ) -> VaultResult<Settlement> {
        let mut next = *self;
        next.accrue_interest(now, rate)?;
        if next.healthy(p)? {
            return Err(VaultError::InvalidInput);
        }
        let factor = next.incentive()?;
        let (seized, shares) = match request {
            Liquidate::Seize(n) => {
                let value = n.mul_div_up(next.price, PRICE_SCALE)?;
                let assets = value.mul_div_up(U256::WAD, factor)?;
                (n, next.borrow.quote(Amount::Assets(assets), true)?.shares)
            }
            Liquidate::RepayShares(n) => {
                let assets = next.borrow.quote(Amount::Shares(n), true)?.assets;
                let value = assets.mul_div_down(factor, U256::WAD)?;
                (value.mul_div_down(PRICE_SCALE, next.price)?, n)
            }
        };
        if shares.is_zero() || shares > p.borrow_shares || seized > p.collateral {
            return Err(VaultError::InvalidInput);
        }
        let mut after = *p;
        after.collateral = p.collateral.checked_sub(seized)?;
        let repaid = next.apply(&mut after, Action::Repay, Amount::Shares(shares), now, rate)?;
        let mut bad_debt = U256::ZERO;
        if after.collateral.is_zero() {
            let residual = next
                .borrow
                .quote(Amount::Shares(after.borrow_shares), false)?;
            bad_debt = residual.assets.min(next.borrow.assets);
            next.borrow.assets = next.borrow.assets.checked_sub(bad_debt)?;
            next.borrow.shares = next.borrow.shares.checked_sub(after.borrow_shares)?;
            next.supply.assets = next.supply.assets.checked_sub(bad_debt)?;
            after.borrow_shares = U256::ZERO;
        }
        *self = next;
        *p = after;
        Ok(Settlement {
            repaid,
            seized,
            bad_debt,
        })
    }

    /// Accrue before pricing. Commit the market and position together on success.
    pub fn apply(
        &mut self,
        position: &mut Position,
        action: Action,
        amount: Amount,
        now: u64,
        rate: U256,
    ) -> VaultResult<Totals> {
        let (Amount::Assets(n) | Amount::Shares(n)) = amount;
        if n.is_zero() {
            return Err(VaultError::InvalidInput);
        }
        let mut next = *self;
        next.accrue_interest(now, rate)?;
        let borrowing = matches!(action, Action::Borrow);
        if borrowing && !next.healthy(position)? {
            return Err(VaultError::InsufficientBalance);
        }
        let mut after = *position;
        let (book, balance) = match action {
            Action::Supply | Action::Withdraw => (&mut next.supply, &mut after.supply_shares),
            Action::Borrow | Action::Repay => (&mut next.borrow, &mut after.borrow_shares),
        };
        let delta = book.quote(amount, matches!(action, Action::Withdraw | Action::Borrow))?;
        let new_balance = match action {
            Action::Supply | Action::Borrow => {
                book.assets = book.assets.checked_add(delta.assets)?;
                book.shares = book.shares.checked_add(delta.shares)?;
                balance.checked_add(delta.shares)?
            }
            Action::Withdraw | Action::Repay => {
                if delta.shares > *balance {
                    return Err(VaultError::InsufficientBalance);
                }
                book.assets = match action {
                    Action::Repay => book.assets.zero_floor_sub(delta.assets),
                    _ => book.assets.checked_sub(delta.assets)?,
                };
                book.shares = book.shares.checked_sub(delta.shares)?;
                balance.checked_sub(delta.shares)?
            }
        };
        *balance = new_balance;
        if next.borrow.assets > next.supply.assets || (borrowing && !next.healthy(&after)?) {
            return Err(VaultError::InsufficientBalance);
        }
        *position = after;
        *self = next;
        Ok(delta)
    }
}

pub mod vault;

#[cfg(test)]
mod tests;
