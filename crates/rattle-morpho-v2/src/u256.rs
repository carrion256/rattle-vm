//! Checked 256-bit unsigned and signed-delta arithmetic for the Morpho Vault V2
//! kernel reference suite.
//!
//! `U256` stores four big-endian 64-bit limbs (`[msw, .., lsw]`) so the derived
//! `Ord` / `PartialOrd` matches exact unsigned 256-bit ordering. All arithmetic
//! is total, `no_std`, `unsafe`-free, and panic-free: overflow, underflow,
//! division by zero, and narrowing cast overflow surface as `VaultError`.

use core::cmp::Ordering;

use crate::types::{VaultError, VaultResult};

/// Checked 256-bit unsigned integer.
///
/// Limbs are stored in big-endian order: `self.0[0]` holds bits `192..256`
/// (most significant) and `self.0[3]` holds bits `0..64` (least significant),
/// so the derived `Ord` and `PartialOrd` match exact 256-bit unsigned ordering.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct U256([u64; 4]);

/// Sign-magnitude 256-bit signed delta (range `[-U256::MAX, +U256::MAX]`).
///
/// Canonical zero invariant: `magnitude.is_zero()` always implies `!negative`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct I256 {
    negative: bool,
    magnitude: U256,
}

const _: () = assert!(core::mem::size_of::<U256>() == 32);
const _: () = assert!(core::mem::size_of::<I256>() == 40);

impl U256 {
    /// Zero (`0`).
    pub const ZERO: Self = Self([0, 0, 0, 0]);

    /// One (`1`).
    pub const ONE: Self = Self([0, 0, 0, 1]);

    /// Fixed-point unit `1e18` (`1_000_000_000_000_000_000`).
    pub const WAD: Self = Self([0, 0, 0, 1_000_000_000_000_000_000]);

    /// Maximum representable 256-bit unsigned integer (`2^256 - 1`).
    pub const MAX: Self = Self([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);

    /// Constructs a `U256` from a `u64`.
    #[inline]
    pub const fn from_u64(value: u64) -> Self {
        Self([0, 0, 0, value])
    }

    /// Constructs a `U256` from a `u128`.
    #[inline]
    pub const fn from_u128(value: u128) -> Self {
        Self([0, 0, (value >> 64) as u64, value as u64])
    }

    /// Returns `true` when all 256 bits are zero.
    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }

    /// Decodes a 32-byte big-endian representation.
    pub const fn from_be_bytes(bytes: [u8; 32]) -> Self {
        Self([
            u64::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            u64::from_be_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            u64::from_be_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            u64::from_be_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]),
        ])
    }

    /// Encodes as 32 big-endian bytes.
    pub const fn to_be_bytes(self) -> [u8; 32] {
        let b0 = self.0[0].to_be_bytes();
        let b1 = self.0[1].to_be_bytes();
        let b2 = self.0[2].to_be_bytes();
        let b3 = self.0[3].to_be_bytes();
        [
            b0[0], b0[1], b0[2], b0[3], b0[4], b0[5], b0[6], b0[7], b1[0], b1[1], b1[2], b1[3],
            b1[4], b1[5], b1[6], b1[7], b2[0], b2[1], b2[2], b2[3], b2[4], b2[5], b2[6], b2[7],
            b3[0], b3[1], b3[2], b3[3], b3[4], b3[5], b3[6], b3[7],
        ]
    }

    /// Decodes a 32-byte little-endian representation.
    pub const fn from_le_bytes(bytes: [u8; 32]) -> Self {
        Self([
            u64::from_le_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]),
            u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
        ])
    }

    /// Encodes as 32 little-endian bytes.
    pub const fn to_le_bytes(self) -> [u8; 32] {
        let b3 = self.0[3].to_le_bytes();
        let b2 = self.0[2].to_le_bytes();
        let b1 = self.0[1].to_le_bytes();
        let b0 = self.0[0].to_le_bytes();
        [
            b3[0], b3[1], b3[2], b3[3], b3[4], b3[5], b3[6], b3[7], b2[0], b2[1], b2[2], b2[3],
            b2[4], b2[5], b2[6], b2[7], b1[0], b1[1], b1[2], b1[3], b1[4], b1[5], b1[6], b1[7],
            b0[0], b0[1], b0[2], b0[3], b0[4], b0[5], b0[6], b0[7],
        ]
    }

    #[inline]
    const fn to_u128_pair(self) -> (u128, u128) {
        let hi = ((self.0[0] as u128) << 64) | (self.0[1] as u128);
        let lo = ((self.0[2] as u128) << 64) | (self.0[3] as u128);
        (hi, lo)
    }

    #[inline]
    const fn from_u128_pair(hi: u128, lo: u128) -> Self {
        Self([(hi >> 64) as u64, hi as u64, (lo >> 64) as u64, lo as u64])
    }

    #[inline]
    const fn to_le_limbs(self) -> [u64; 4] {
        [self.0[3], self.0[2], self.0[1], self.0[0]]
    }

    #[inline]
    const fn from_le_limbs(limbs: [u64; 4]) -> Self {
        Self([limbs[3], limbs[2], limbs[1], limbs[0]])
    }

    /// Checked addition (`self + rhs`), returning `ArithmeticOverflow` on overflow.
    pub fn checked_add(self, rhs: Self) -> VaultResult<Self> {
        let (a_hi, a_lo) = self.to_u128_pair();
        let (b_hi, b_lo) = rhs.to_u128_pair();
        let (lo, carry1) = a_lo.overflowing_add(b_lo);
        let (hi1, carry2) = a_hi.overflowing_add(b_hi);
        let (hi, carry3) = hi1.overflowing_add(u128::from(carry1));
        if carry2 || carry3 {
            Err(VaultError::ArithmeticOverflow)
        } else {
            Ok(Self::from_u128_pair(hi, lo))
        }
    }

    /// Checked subtraction (`self - rhs`), returning `ArithmeticOverflow` on underflow.
    pub fn checked_sub(self, rhs: Self) -> VaultResult<Self> {
        let (a_hi, a_lo) = self.to_u128_pair();
        let (b_hi, b_lo) = rhs.to_u128_pair();
        let (lo, borrow1) = a_lo.overflowing_sub(b_lo);
        let (hi1, borrow2) = a_hi.overflowing_sub(b_hi);
        let (hi, borrow3) = hi1.overflowing_sub(u128::from(borrow1));
        if borrow2 || borrow3 {
            Err(VaultError::ArithmeticOverflow)
        } else {
            Ok(Self::from_u128_pair(hi, lo))
        }
    }

    /// Checked multiplication (`self * rhs`), returning `ArithmeticOverflow` if
    /// the exact product is `>= 2^256`.
    pub fn checked_mul(self, rhs: Self) -> VaultResult<Self> {
        let prod = mul_wide(self, rhs);
        if (prod[4] | prod[5] | prod[6] | prod[7]) != 0 {
            Err(VaultError::ArithmeticOverflow)
        } else {
            Ok(Self::from_le_limbs([prod[0], prod[1], prod[2], prod[3]]))
        }
    }

    /// Checked truncating division (`self / rhs`), returning `DivisionByZero` when `rhs == 0`.
    pub fn checked_div(self, rhs: Self) -> VaultResult<Self> {
        let (quot, _) = self.checked_div_rem(rhs)?;
        Ok(quot)
    }

    /// Checked remainder (`self % rhs`), returning `DivisionByZero` when `rhs == 0`.
    pub fn checked_rem(self, rhs: Self) -> VaultResult<Self> {
        let (_, rem) = self.checked_div_rem(rhs)?;
        Ok(rem)
    }

    /// Checked quotient and remainder `(self / rhs, self % rhs)`.
    pub fn checked_div_rem(self, rhs: Self) -> VaultResult<(Self, Self)> {
        let lo = self.to_le_limbs();
        div_rem_512_by_256([lo[0], lo[1], lo[2], lo[3], 0, 0, 0, 0], rhs)
    }

    /// Checked `floor(self * y / d)` using an exact 512-bit intermediate product.
    ///
    /// Returns `DivisionByZero` if `d == 0` and `ArithmeticOverflow` if the
    /// final quotient does not fit in `U256`.
    pub fn mul_div_down(self, y: Self, d: Self) -> VaultResult<Self> {
        let prod = mul_wide(self, y);
        let (quot, _) = div_rem_512_by_256(prod, d)?;
        Ok(quot)
    }

    /// Checked `ceil(self * y / d)` (= `floor((self * y + (d - 1)) / d)`) using
    /// an exact 512-bit intermediate product.
    ///
    /// Returns `DivisionByZero` if `d == 0` and `ArithmeticOverflow` if the
    /// rounded quotient does not fit in `U256`.
    pub fn mul_div_up(self, y: Self, d: Self) -> VaultResult<Self> {
        let prod = mul_wide(self, y);
        let (quot, rem) = div_rem_512_by_256(prod, d)?;
        if rem.is_zero() {
            Ok(quot)
        } else {
            quot.checked_add(Self::ONE)
        }
    }

    /// Saturating subtraction: returns `self - rhs` if `self > rhs`, otherwise `0`.
    pub fn zero_floor_sub(self, rhs: Self) -> Self {
        match self.checked_sub(rhs) {
            Ok(diff) => diff,
            Err(_) => Self::ZERO,
        }
    }

    /// Returns the smaller of `self` and `other`.
    pub const fn min(self, other: Self) -> Self {
        let mut i = 0;
        while i < 4 {
            if self.0[i] < other.0[i] {
                return self;
            }
            if self.0[i] > other.0[i] {
                return other;
            }
            i += 1;
        }
        self
    }

    /// Narrowing cast to `u128`, returning `CastOverflow` if `self > u128::MAX`.
    pub fn checked_to_u128(self) -> VaultResult<u128> {
        if self.0[0] == 0 && self.0[1] == 0 {
            Ok(((self.0[2] as u128) << 64) | (self.0[3] as u128))
        } else {
            Err(VaultError::CastOverflow)
        }
    }

    /// Narrowing cast to `u64`, returning `CastOverflow` if `self > u64::MAX`.
    pub fn checked_to_u64(self) -> VaultResult<u64> {
        if self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 {
            Ok(self.0[3])
        } else {
            Err(VaultError::CastOverflow)
        }
    }

    /// Checked addition of a signed `I256` delta to an unsigned `U256`.
    ///
    /// Returns `ArithmeticOverflow` if the result would be `< 0` or `> U256::MAX`.
    pub fn checked_add_signed(self, delta: I256) -> VaultResult<U256> {
        if delta.negative {
            self.checked_sub(delta.magnitude)
        } else {
            self.checked_add(delta.magnitude)
        }
    }

    /// Exact signed difference `new - old`.
    pub fn signed_difference(new: Self, old: Self) -> I256 {
        match new.checked_sub(old) {
            Ok(magnitude) => I256 {
                negative: false,
                magnitude,
            },
            Err(_) => {
                // `new < old`, so `old - new` is strictly positive and cannot underflow.
                let magnitude = old.zero_floor_sub(new);
                I256 {
                    negative: !magnitude.is_zero(),
                    magnitude,
                }
            }
        }
    }
}

impl From<u64> for U256 {
    #[inline]
    fn from(value: u64) -> Self {
        Self::from_u64(value)
    }
}

impl From<u128> for U256 {
    #[inline]
    fn from(value: u128) -> Self {
        Self::from_u128(value)
    }
}

impl I256 {
    /// Zero (`0`).
    pub const ZERO: Self = Self {
        negative: false,
        magnitude: U256::ZERO,
    };

    /// Constructs a signed `I256` from an `i64` (including `i64::MIN` without overflow).
    #[inline]
    pub const fn from_i64(value: i64) -> Self {
        Self {
            negative: value < 0,
            magnitude: U256::from_u64(value.unsigned_abs()),
        }
    }

    /// Constructs a signed `I256` from an `i128` (including `i128::MIN` without overflow).
    #[inline]
    pub const fn from_i128(value: i128) -> Self {
        Self {
            negative: value < 0,
            magnitude: U256::from_u128(value.unsigned_abs()),
        }
    }

    /// Constructs a non-negative `I256` from a `U256`.
    #[inline]
    pub const fn from_u256(value: U256) -> Self {
        Self {
            negative: false,
            magnitude: value,
        }
    }

    /// Constructs an `I256` from sign and magnitude, canonicalizing `-0` to `+0`.
    #[inline]
    pub const fn from_parts(negative: bool, magnitude: U256) -> Self {
        Self {
            negative: negative && !magnitude.is_zero(),
            magnitude,
        }
    }

    /// Returns `true` if strictly less than zero.
    #[inline]
    pub const fn is_negative(self) -> bool {
        self.negative
    }

    /// Returns `true` if equal to zero.
    #[inline]
    pub const fn is_zero(self) -> bool {
        self.magnitude.is_zero()
    }

    /// Returns the unsigned absolute value `|self|`.
    #[inline]
    pub const fn magnitude(self) -> U256 {
        self.magnitude
    }

    /// Returns `-self` (canonicalizing `-0` to `+0`).
    #[inline]
    pub const fn negated(self) -> Self {
        Self::from_parts(!self.negative, self.magnitude)
    }
}

impl Ord for I256 {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.negative, other.negative) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => self.magnitude.cmp(&other.magnitude),
            (true, true) => other.magnitude.cmp(&self.magnitude),
        }
    }
}

impl PartialOrd for I256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl From<i64> for I256 {
    #[inline]
    fn from(value: i64) -> Self {
        Self::from_i64(value)
    }
}

impl From<i128> for I256 {
    #[inline]
    fn from(value: i128) -> Self {
        Self::from_i128(value)
    }
}

impl From<U256> for I256 {
    #[inline]
    fn from(value: U256) -> Self {
        Self::from_u256(value)
    }
}

/// Exact 256x256 -> 512-bit schoolbook multiplication returning 8 little-endian `u64` limbs.
fn mul_wide(a: U256, b: U256) -> [u64; 8] {
    let al = a.to_le_limbs();
    let bl = b.to_le_limbs();
    let mut prod = [0u64; 8];
    let mut i = 0;
    while i < 4 {
        let mut carry = 0u128;
        let ai = al[i] as u128;
        let mut j = 0;
        while j < 4 {
            let idx = i + j;
            // Upper bound: (2^64 - 1)^2 + (2^64 - 1) + (2^64 - 1) = 2^128 - 1 = u128::MAX.
            let acc = ai * (bl[j] as u128) + (prod[idx] as u128) + carry;
            prod[idx] = acc as u64;
            carry = acc >> 64;
            j += 1;
        }
        prod[i + 4] = carry as u64;
        i += 1;
    }
    prod
}

/// Shifts 128 bits of dividend (`src`, MSB first) into the running remainder `(r_hi, r_lo) < d`,
/// returning `(new_r_hi, new_r_lo, quot_128)`.
fn div_rem_step_128(
    mut r_hi: u128,
    mut r_lo: u128,
    src: u128,
    d_hi: u128,
    d_lo: u128,
) -> (u128, u128, u128) {
    let mut q = 0u128;
    let mut bit = 128u32;
    while bit > 0 {
        bit -= 1;
        let in_bit = (src >> bit) & 1;
        let carry = (r_hi >> 127) != 0;
        r_hi = (r_hi << 1) | (r_lo >> 127);
        r_lo = (r_lo << 1) | in_bit;
        if carry || r_hi > d_hi || (r_hi == d_hi && r_lo >= d_lo) {
            let (new_lo, borrow) = r_lo.overflowing_sub(d_lo);
            r_lo = new_lo;
            r_hi = r_hi.wrapping_sub(d_hi).wrapping_sub(u128::from(borrow));
            q |= 1u128 << bit;
        }
    }
    (r_hi, r_lo, q)
}

/// Divides a 512-bit little-endian integer by a 256-bit `divisor`.
///
/// Returns `DivisionByZero` if `divisor == 0`, and `ArithmeticOverflow` if
/// `floor(dividend / divisor) >= 2^256` (equivalently `dividend_hi >= divisor`).
fn div_rem_512_by_256(dividend_le: [u64; 8], divisor: U256) -> VaultResult<(U256, U256)> {
    if divisor.is_zero() {
        return Err(VaultError::DivisionByZero);
    }
    let hi = U256::from_le_limbs([
        dividend_le[4],
        dividend_le[5],
        dividend_le[6],
        dividend_le[7],
    ]);
    if hi >= divisor {
        return Err(VaultError::ArithmeticOverflow);
    }
    let lo = U256::from_le_limbs([
        dividend_le[0],
        dividend_le[1],
        dividend_le[2],
        dividend_le[3],
    ]);
    let (r_hi, r_lo) = hi.to_u128_pair();
    let (lo_hi, lo_lo) = lo.to_u128_pair();
    let (d_hi, d_lo) = divisor.to_u128_pair();

    let (r_hi, r_lo, q_hi) = div_rem_step_128(r_hi, r_lo, lo_hi, d_hi, d_lo);
    let (r_hi, r_lo, q_lo) = div_rem_step_128(r_hi, r_lo, lo_lo, d_hi, d_lo);

    Ok((
        U256::from_u128_pair(q_hi, q_lo),
        U256::from_u128_pair(r_hi, r_lo),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pow2(exp: u32) -> U256 {
        assert!(exp < 256);
        let mut bytes = [0u8; 32];
        let byte_from_lsb = (exp / 8) as usize;
        let bit_in_byte = (exp % 8) as u8;
        bytes[31 - byte_from_lsb] = 1u8 << bit_in_byte;
        U256::from_be_bytes(bytes)
    }

    #[test]
    fn constants_and_constructors() {
        assert!(U256::ZERO.is_zero());
        assert_eq!(U256::default(), U256::ZERO);
        assert!(!U256::ONE.is_zero());
        assert_eq!(U256::ONE, U256::from_u64(1));
        assert_eq!(U256::WAD, U256::from_u64(1_000_000_000_000_000_000));
        assert_eq!(U256::from_u128(0), U256::ZERO);
        assert_eq!(U256::from_u128(u64::MAX as u128), U256::from_u64(u64::MAX));
        assert_eq!(U256::from_u128(1u128 << 64), pow2(64));
        assert!(!pow2(64).is_zero());
        assert!(!pow2(128).is_zero());
        assert!(!pow2(192).is_zero());
        assert!(!pow2(255).is_zero());
    }

    #[test]
    fn ordering_and_min_across_all_limbs() {
        let ladder = [
            U256::ZERO,
            U256::ONE,
            U256::from_u64(u64::MAX),
            pow2(64),
            pow2(64).checked_add(U256::ONE).unwrap(),
            U256::from_u128(u128::MAX),
            pow2(128),
            pow2(128).checked_add(U256::ONE).unwrap(),
            pow2(192),
            pow2(255),
            U256::MAX.checked_sub(U256::ONE).unwrap(),
            U256::MAX,
        ];
        for i in 0..ladder.len() {
            assert_eq!(ladder[i].min(ladder[i]), ladder[i]);
            for j in (i + 1)..ladder.len() {
                assert!(ladder[i] < ladder[j], "expected ladder[{i}] < ladder[{j}]");
                assert!(ladder[j] > ladder[i]);
                assert_eq!(ladder[i].min(ladder[j]), ladder[i]);
                assert_eq!(ladder[j].min(ladder[i]), ladder[i]);
            }
        }
    }

    #[test]
    fn byte_round_trips_and_endianness() {
        let mut pattern = [0u8; 32];
        for (i, slot) in pattern.iter_mut().enumerate() {
            *slot = (i as u8).wrapping_mul(7).wrapping_add(1);
        }
        let val = U256::from_be_bytes(pattern);
        assert_eq!(val.to_be_bytes(), pattern);

        let mut rev = pattern;
        rev.reverse();
        assert_eq!(val.to_le_bytes(), rev);
        assert_eq!(U256::from_le_bytes(rev), val);

        let mut be_one = [0u8; 32];
        be_one[31] = 1;
        assert_eq!(U256::ONE.to_be_bytes(), be_one);
        assert_eq!(U256::from_be_bytes(be_one), U256::ONE);

        let mut le_one = [0u8; 32];
        le_one[0] = 1;
        assert_eq!(U256::ONE.to_le_bytes(), le_one);
        assert_eq!(U256::from_le_bytes(le_one), U256::ONE);

        let mut be_msb = [0u8; 32];
        be_msb[0] = 0x80;
        let mut le_msb = [0u8; 32];
        le_msb[31] = 0x80;
        assert_eq!(U256::from_be_bytes(be_msb), pow2(255));
        assert_eq!(U256::from_le_bytes(le_msb), pow2(255));
    }

    #[test]
    fn checked_add_boundaries_and_overflow() {
        assert_eq!(
            U256::from_u64(u64::MAX).checked_add(U256::ONE),
            Ok(pow2(64))
        );
        assert_eq!(
            U256::from_u128(u128::MAX).checked_add(U256::ONE),
            Ok(pow2(128))
        );
        let max_192 = pow2(192).checked_sub(U256::ONE).unwrap();
        assert_eq!(max_192.checked_add(U256::ONE), Ok(pow2(192)));

        let max_minus_1 = U256::MAX.checked_sub(U256::ONE).unwrap();
        assert_eq!(max_minus_1.checked_add(U256::ONE), Ok(U256::MAX));
        assert_eq!(U256::MAX.checked_add(U256::ZERO), Ok(U256::MAX));
        assert_eq!(
            U256::MAX.checked_add(U256::ONE),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            U256::MAX.checked_add(U256::MAX),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            pow2(255).checked_add(pow2(255)),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            pow2(255)
                .checked_sub(U256::ONE)
                .unwrap()
                .checked_add(pow2(255)),
            Ok(U256::MAX)
        );
    }

    #[test]
    fn checked_sub_and_zero_floor_sub() {
        assert_eq!(
            pow2(64).checked_sub(U256::ONE),
            Ok(U256::from_u64(u64::MAX))
        );
        assert_eq!(
            pow2(128).checked_sub(U256::ONE),
            Ok(U256::from_u128(u128::MAX))
        );
        assert_eq!(U256::MAX.checked_sub(U256::MAX), Ok(U256::ZERO));
        assert_eq!(
            U256::ZERO.checked_sub(U256::ONE),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            pow2(128).checked_sub(pow2(128).checked_add(U256::ONE).unwrap()),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            U256::ZERO.checked_sub(U256::MAX),
            Err(VaultError::ArithmeticOverflow)
        );

        assert_eq!(
            U256::from_u64(10).zero_floor_sub(U256::from_u64(3)),
            U256::from_u64(7)
        );
        assert_eq!(
            U256::from_u64(10).zero_floor_sub(U256::from_u64(10)),
            U256::ZERO
        );
        assert_eq!(
            U256::from_u64(3).zero_floor_sub(U256::from_u64(10)),
            U256::ZERO
        );
        assert_eq!(U256::ZERO.zero_floor_sub(U256::MAX), U256::ZERO);
        assert_eq!(U256::MAX.zero_floor_sub(U256::ZERO), U256::MAX);
    }

    #[test]
    fn checked_mul_boundaries_and_overflow() {
        assert_eq!(U256::ZERO.checked_mul(U256::MAX), Ok(U256::ZERO));
        assert_eq!(U256::MAX.checked_mul(U256::ZERO), Ok(U256::ZERO));
        assert_eq!(U256::ONE.checked_mul(U256::MAX), Ok(U256::MAX));
        assert_eq!(pow2(64).checked_mul(pow2(64)), Ok(pow2(128)));
        assert_eq!(pow2(128).checked_mul(pow2(127)), Ok(pow2(255)));

        // (2^128 - 1) * (2^128 + 1) == 2^256 - 1 == U256::MAX
        let a = U256::from_u128(u128::MAX);
        let b = pow2(128).checked_add(U256::ONE).unwrap();
        assert_eq!(a.checked_mul(b), Ok(U256::MAX));

        assert_eq!(
            pow2(128).checked_mul(pow2(128)),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            pow2(255).checked_mul(U256::from_u64(2)),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            U256::MAX.checked_mul(U256::from_u64(2)),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            U256::MAX.checked_mul(U256::MAX),
            Err(VaultError::ArithmeticOverflow)
        );
    }

    #[test]
    fn checked_div_and_rem_edges_and_identities() {
        assert_eq!(
            U256::ZERO.checked_div(U256::ZERO),
            Err(VaultError::DivisionByZero)
        );
        assert_eq!(
            U256::MAX.checked_div(U256::ZERO),
            Err(VaultError::DivisionByZero)
        );
        assert_eq!(
            U256::ZERO.checked_rem(U256::ZERO),
            Err(VaultError::DivisionByZero)
        );
        assert_eq!(
            U256::MAX.checked_rem(U256::ZERO),
            Err(VaultError::DivisionByZero)
        );

        assert_eq!(U256::MAX.checked_div(U256::ONE), Ok(U256::MAX));
        assert_eq!(U256::MAX.checked_rem(U256::ONE), Ok(U256::ZERO));
        assert_eq!(U256::MAX.checked_div(U256::MAX), Ok(U256::ONE));
        assert_eq!(U256::MAX.checked_rem(U256::MAX), Ok(U256::ZERO));
        assert_eq!(
            U256::from_u64(5).checked_div(U256::from_u64(9)),
            Ok(U256::ZERO)
        );
        assert_eq!(
            U256::from_u64(5).checked_rem(U256::from_u64(9)),
            Ok(U256::from_u64(5))
        );

        // Exercises MSB-set divisor and carry path during long division.
        let big_d = pow2(255).checked_add(U256::from_u64(5)).unwrap();
        let (q, r) = U256::MAX.checked_div_rem(big_d).unwrap();
        assert_eq!(q, U256::ONE);
        assert_eq!(r, U256::MAX.checked_sub(big_d).unwrap());

        let dividends = [
            U256::ZERO,
            U256::ONE,
            U256::WAD,
            U256::from_u128(u128::MAX),
            pow2(192).checked_add(U256::from_u64(123_456_789)).unwrap(),
            pow2(255).checked_add(U256::from_u64(17)).unwrap(),
            U256::MAX,
        ];
        let divisors = [
            U256::ONE,
            U256::from_u64(2),
            U256::from_u64(3),
            U256::WAD,
            pow2(64).checked_add(U256::from_u64(7)).unwrap(),
            pow2(128).checked_sub(U256::ONE).unwrap(),
            pow2(255).checked_add(U256::ONE).unwrap(),
            U256::MAX,
        ];
        for &a in &dividends {
            for &d in &divisors {
                let q = a.checked_div(d).unwrap();
                let r = a.checked_rem(d).unwrap();
                assert!(r < d);
                assert_eq!(q.checked_mul(d).unwrap().checked_add(r).unwrap(), a);
            }
        }
    }

    #[test]
    fn mul_div_rounding_and_512_bit_intermediates() {
        // Division by zero always reports DivisionByZero regardless of numerator.
        assert_eq!(
            U256::ZERO.mul_div_down(U256::ZERO, U256::ZERO),
            Err(VaultError::DivisionByZero)
        );
        assert_eq!(
            U256::ZERO.mul_div_up(U256::ZERO, U256::ZERO),
            Err(VaultError::DivisionByZero)
        );
        assert_eq!(
            U256::MAX.mul_div_down(U256::MAX, U256::ZERO),
            Err(VaultError::DivisionByZero)
        );
        assert_eq!(
            U256::MAX.mul_div_up(U256::MAX, U256::ZERO),
            Err(VaultError::DivisionByZero)
        );

        // Zero numerator with non-zero divisor.
        assert_eq!(
            U256::ZERO.mul_div_down(U256::MAX, U256::WAD),
            Ok(U256::ZERO)
        );
        assert_eq!(U256::ZERO.mul_div_up(U256::MAX, U256::WAD), Ok(U256::ZERO));
        assert_eq!(
            U256::MAX.mul_div_down(U256::ZERO, U256::ONE),
            Ok(U256::ZERO)
        );
        assert_eq!(U256::MAX.mul_div_up(U256::ZERO, U256::ONE), Ok(U256::ZERO));

        // Exact division vs remainder rounding.
        assert_eq!(
            U256::from_u64(10).mul_div_down(U256::from_u64(6), U256::from_u64(3)),
            Ok(U256::from_u64(20))
        );
        assert_eq!(
            U256::from_u64(10).mul_div_up(U256::from_u64(6), U256::from_u64(3)),
            Ok(U256::from_u64(20))
        );
        assert_eq!(
            U256::from_u64(10).mul_div_down(U256::from_u64(7), U256::from_u64(3)),
            Ok(U256::from_u64(23))
        );
        assert_eq!(
            U256::from_u64(10).mul_div_up(U256::from_u64(7), U256::from_u64(3)),
            Ok(U256::from_u64(24))
        );
        assert_eq!(
            U256::ONE.mul_div_down(U256::ONE, U256::from_u64(2)),
            Ok(U256::ZERO)
        );
        assert_eq!(
            U256::ONE.mul_div_up(U256::ONE, U256::from_u64(2)),
            Ok(U256::ONE)
        );

        // 512-bit intermediate product whose final quotient fits in U256.
        assert_eq!(U256::MAX.mul_div_down(U256::WAD, U256::WAD), Ok(U256::MAX));
        assert_eq!(U256::MAX.mul_div_up(U256::WAD, U256::WAD), Ok(U256::MAX));
        assert_eq!(U256::MAX.mul_div_down(U256::MAX, U256::MAX), Ok(U256::MAX));
        assert_eq!(U256::MAX.mul_div_up(U256::MAX, U256::MAX), Ok(U256::MAX));
        assert_eq!(pow2(200).mul_div_down(pow2(200), pow2(150)), Ok(pow2(250)));
        assert_eq!(pow2(200).mul_div_up(pow2(200), pow2(150)), Ok(pow2(250)));

        // (2^200 + 1)^2 = 2^400 + 2^201 + 1; dividing by 2^150 gives q = 2^250 + 2^51, r = 1.
        let p200_p1 = pow2(200).checked_add(U256::ONE).unwrap();
        let expected_down = pow2(250).checked_add(pow2(51)).unwrap();
        let expected_up = expected_down.checked_add(U256::ONE).unwrap();
        assert_eq!(p200_p1.mul_div_down(p200_p1, pow2(150)), Ok(expected_down));
        assert_eq!(p200_p1.mul_div_up(p200_p1, pow2(150)), Ok(expected_up));

        // Quotient overflow (>= 2^256).
        assert_eq!(
            pow2(128).mul_div_down(pow2(128), U256::ONE),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            U256::MAX.mul_div_down(U256::from_u64(2), U256::ONE),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            U256::MAX.mul_div_down(U256::MAX, U256::MAX.checked_sub(U256::ONE).unwrap()),
            Err(VaultError::ArithmeticOverflow)
        );

        // Exact boundary where floor == U256::MAX with remainder == 1, so ceil overflows U256:
        // (M - 2)^2 = (M - 3) * (M - 1) + 1 where M = 2^256.
        let m_minus_2 = U256::MAX.checked_sub(U256::ONE).unwrap();
        let m_minus_3 = U256::MAX.checked_sub(U256::from_u64(2)).unwrap();
        assert_eq!(m_minus_2.mul_div_down(m_minus_2, m_minus_3), Ok(U256::MAX));
        assert_eq!(
            m_minus_2.mul_div_up(m_minus_2, m_minus_3),
            Err(VaultError::ArithmeticOverflow)
        );
    }

    #[test]
    fn narrowing_casts_and_cast_overflow() {
        assert_eq!(U256::ZERO.checked_to_u64(), Ok(0));
        assert_eq!(U256::ZERO.checked_to_u128(), Ok(0));
        assert_eq!(U256::from_u64(u64::MAX).checked_to_u64(), Ok(u64::MAX));
        assert_eq!(
            U256::from_u64(u64::MAX).checked_to_u128(),
            Ok(u64::MAX as u128)
        );

        assert_eq!(pow2(64).checked_to_u64(), Err(VaultError::CastOverflow));
        assert_eq!(pow2(64).checked_to_u128(), Ok(1u128 << 64));

        assert_eq!(
            U256::from_u128(u128::MAX).checked_to_u64(),
            Err(VaultError::CastOverflow)
        );
        assert_eq!(U256::from_u128(u128::MAX).checked_to_u128(), Ok(u128::MAX));

        assert_eq!(pow2(128).checked_to_u64(), Err(VaultError::CastOverflow));
        assert_eq!(pow2(128).checked_to_u128(), Err(VaultError::CastOverflow));
        assert_eq!(pow2(192).checked_to_u128(), Err(VaultError::CastOverflow));
        assert_eq!(U256::MAX.checked_to_u128(), Err(VaultError::CastOverflow));
        assert_eq!(U256::MAX.checked_to_u64(), Err(VaultError::CastOverflow));
    }

    #[test]
    fn signed_deltas_and_i256_boundaries() {
        let zero = I256::from_i64(0);
        assert!(!zero.is_negative());
        assert!(zero.is_zero());
        assert_eq!(zero.magnitude(), U256::ZERO);
        assert_eq!(zero, I256::ZERO);
        assert_eq!(I256::from_u256(U256::ZERO), I256::ZERO);
        assert_eq!(I256::from_parts(true, U256::ZERO), I256::ZERO);

        let pos = I256::from_i64(i64::MAX);
        assert!(!pos.is_negative());
        assert_eq!(pos.magnitude(), U256::from_u64(i64::MAX as u64));

        let min_i64 = I256::from_i64(i64::MIN);
        assert!(min_i64.is_negative());
        assert_eq!(min_i64.magnitude(), U256::from_u64(1u64 << 63));

        let big_pos = I256::from_u256(U256::MAX);
        assert!(!big_pos.is_negative());
        assert_eq!(big_pos.magnitude(), U256::MAX);

        let big_neg = big_pos.negated();
        assert!(big_neg.is_negative());
        assert_eq!(big_neg.magnitude(), U256::MAX);
        assert!(big_neg < min_i64);
        assert!(min_i64 < I256::ZERO);
        assert!(I256::ZERO < pos);
        assert!(pos < big_pos);

        // signed_difference and checked_add_signed round-trips.
        let pairs = [
            (U256::ZERO, U256::ZERO),
            (U256::from_u64(15), U256::from_u64(7)),
            (U256::from_u64(7), U256::from_u64(15)),
            (U256::WAD, U256::WAD),
            (U256::MAX, U256::ZERO),
            (U256::ZERO, U256::MAX),
            (pow2(200), pow2(128)),
            (pow2(128), pow2(200)),
        ];
        for &(new_val, old_val) in &pairs {
            let delta = U256::signed_difference(new_val, old_val);
            assert_eq!(delta.is_negative(), new_val < old_val);
            assert_eq!(old_val.checked_add_signed(delta), Ok(new_val));
        }

        // checked_add_signed overflow & underflow boundaries.
        assert_eq!(
            U256::MAX.checked_add_signed(I256::from_i64(1)),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            U256::MAX.checked_add_signed(I256::from_i64(0)),
            Ok(U256::MAX)
        );
        assert_eq!(
            U256::ZERO.checked_add_signed(I256::from_i64(-1)),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            U256::from_u64(10).checked_add_signed(I256::from_i64(-10)),
            Ok(U256::ZERO)
        );
        assert_eq!(
            U256::from_u64(10).checked_add_signed(I256::from_i64(-11)),
            Err(VaultError::ArithmeticOverflow)
        );
        assert_eq!(
            U256::from_u64(1u64 << 63).checked_add_signed(I256::from_i64(i64::MIN)),
            Ok(U256::ZERO)
        );
    }
}
