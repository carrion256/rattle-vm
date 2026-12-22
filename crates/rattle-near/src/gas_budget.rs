//! Host-side adapter gas contract (docs/design/abi-and-lifecycle.md §7.4, Q4).
//!
//! Inner VM gas is deterministic `gas-v1`; outer NEAR wasm gas is a resource
//! ceiling.  A caller supplies the constants pinned for its interpreter build and
//! NEAR protocol release:
//!
//! `vm_budget = floor((prepaid_gas - pinned_overhead) / k)`
//!
//! with `pinned_overhead = C_base + C_code*code_len + C_in*input_len +
//! C_mem*memory_size`, checked arithmetic, and `HostCode::BudgetUnavailable`
//! (706) when `k == 0`, the overhead overflows, prepaid gas is below overhead,
//! or the derived budget is zero.  Observed `used_gas` never enters this
//! computation; view mode uses the separate pinned `VIEW_VM_BUDGET_V1` ceiling.

use vm_interp::abi::HostCode;
use vm_types::Gas;

/// Pinned outer-gas-per-inner-cycle and affine overhead constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterGasContract {
    /// `k`: outer wasm gas units per VM `gas-v1` cycle; must be nonzero.
    pub k_outer_gas_per_vm_cycle: Gas,
    /// `C_base`: fixed call/terminal-reserve overhead in outer gas units.
    pub base_overhead: Gas,
    /// `C_code`: overhead per raw container byte read/parsed.
    pub code_byte_overhead: Gas,
    /// `C_in`: overhead per input byte copied/decoded.
    pub input_byte_overhead: Gas,
    /// `C_mem`: overhead per guest memory byte zeroed/set up.
    pub memory_byte_overhead: Gas,
}

impl AdapterGasContract {
    /// Checked affine pinned overhead `C_base + C_code*code_len +
    /// C_in*input_len + C_mem*memory_size`.
    pub fn pinned_overhead(
        &self,
        code_len: u64,
        input_len: u64,
        memory_size: u64,
    ) -> Result<Gas, HostCode> {
        let code = self
            .code_byte_overhead
            .checked_mul(code_len)
            .ok_or(HostCode::BudgetUnavailable)?;
        let input = self
            .input_byte_overhead
            .checked_mul(input_len)
            .ok_or(HostCode::BudgetUnavailable)?;
        let memory = self
            .memory_byte_overhead
            .checked_mul(memory_size)
            .ok_or(HostCode::BudgetUnavailable)?;
        self.base_overhead
            .checked_add(code)
            .and_then(|v| v.checked_add(input))
            .and_then(|v| v.checked_add(memory))
            .ok_or(HostCode::BudgetUnavailable)
    }

    /// Derive the determinism-preserving VM budget from deterministic call inputs.
    pub fn derive_vm_budget(
        &self,
        prepaid_gas: Gas,
        code_len: u64,
        input_len: u64,
        memory_size: u64,
    ) -> Result<Gas, HostCode> {
        if self.k_outer_gas_per_vm_cycle == 0 {
            return Err(HostCode::BudgetUnavailable);
        }
        let overhead = self.pinned_overhead(code_len, input_len, memory_size)?;
        if prepaid_gas < overhead {
            return Err(HostCode::BudgetUnavailable);
        }
        let budget = (prepaid_gas - overhead) / self.k_outer_gas_per_vm_cycle;
        if budget == 0 {
            return Err(HostCode::BudgetUnavailable);
        }
        Ok(budget)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contract() -> AdapterGasContract {
        AdapterGasContract {
            k_outer_gas_per_vm_cycle: 10,
            base_overhead: 100,
            code_byte_overhead: 2,
            input_byte_overhead: 3,
            memory_byte_overhead: 5,
        }
    }

    #[test]
    fn pinned_overhead_is_affine_and_checked() {
        let c = contract();
        assert_eq!(c.pinned_overhead(10, 4, 20), Ok(232));
        assert_eq!(c.pinned_overhead(0, 0, 0), Ok(100));
        assert_eq!(
            c.pinned_overhead(u64::MAX, 0, 0),
            Err(HostCode::BudgetUnavailable)
        );
    }

    #[test]
    fn budget_is_floored_and_rejects_insufficient_prepaid() {
        let c = contract();
        assert_eq!(c.derive_vm_budget(1_000, 10, 4, 20), Ok(76));
        assert_eq!(
            c.derive_vm_budget(232, 10, 4, 20),
            Err(HostCode::BudgetUnavailable)
        );
        assert_eq!(
            c.derive_vm_budget(241, 10, 4, 20),
            Err(HostCode::BudgetUnavailable)
        );
        assert_eq!(c.derive_vm_budget(242, 10, 4, 20), Ok(1));
        assert_eq!(
            c.derive_vm_budget(231, 10, 4, 20),
            Err(HostCode::BudgetUnavailable)
        );
    }

    #[test]
    fn zero_conversion_or_overflow_is_budget_unavailable() {
        let mut c = contract();
        c.k_outer_gas_per_vm_cycle = 0;
        assert_eq!(
            c.derive_vm_budget(1_000, 0, 0, 0),
            Err(HostCode::BudgetUnavailable)
        );
        let mut c = contract();
        c.base_overhead = u64::MAX;
        assert_eq!(c.pinned_overhead(1, 0, 0), Err(HostCode::BudgetUnavailable));
        assert_eq!(
            c.derive_vm_budget(u64::MAX, 1, 0, 0),
            Err(HostCode::BudgetUnavailable)
        );
    }
}
