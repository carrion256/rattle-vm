//! Bounds-checked little-endian cursor over a section slice.
//!
//! Every read takes the [`ErrorCode`] to return on truncation so each section
//! parser maps a short read to its own validation code (never panics).

use vm_spec::error::ErrorCode;

pub(crate) struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub(crate) fn is_exhausted(&self) -> bool {
        self.pos == self.data.len()
    }

    pub(crate) fn position(&self) -> usize {
        self.pos
    }

    pub(crate) fn read_u8(&mut self, err: ErrorCode) -> Result<u8, ErrorCode> {
        let byte = *self.data.get(self.pos).ok_or(err)?;
        self.pos += 1;
        Ok(byte)
    }

    pub(crate) fn read_u16(&mut self, err: ErrorCode) -> Result<u16, ErrorCode> {
        let end = self.pos.checked_add(2).ok_or(err)?;
        let slice = self.data.get(self.pos..end).ok_or(err)?;
        self.pos = end;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    pub(crate) fn read_u32(&mut self, err: ErrorCode) -> Result<u32, ErrorCode> {
        let end = self.pos.checked_add(4).ok_or(err)?;
        let slice = self.data.get(self.pos..end).ok_or(err)?;
        self.pos = end;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    pub(crate) fn read_u64(&mut self, err: ErrorCode) -> Result<u64, ErrorCode> {
        let end = self.pos.checked_add(8).ok_or(err)?;
        let slice = self.data.get(self.pos..end).ok_or(err)?;
        self.pos = end;
        Ok(u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    /// Read `n` bytes as a borrowed slice.
    pub(crate) fn read_bytes(&mut self, n: usize, err: ErrorCode) -> Result<&'a [u8], ErrorCode> {
        let end = self.pos.checked_add(n).ok_or(err)?;
        let slice = self.data.get(self.pos..end).ok_or(err)?;
        self.pos = end;
        Ok(slice)
    }
}
