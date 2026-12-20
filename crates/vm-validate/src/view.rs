//! Parsed view of a validated `.rvm` container.
//!
//! This is the data `vm-validate` hands to deploy tooling and to the
//! interpreter (`vm-interp`/`vm-exec-core`). The bytecode slices borrow the
//! original container bytes; the tables are decoded into owned metadata so
//! consumers never re-parse counts and offsets. Nothing here is trusted until
//! [`crate::validate`] returned it: the fields record what the validator proved
//! about the container (schemas, bounds, indices, stack discipline).

use alloc::vec::Vec;

use vm_spec::bytecode::{BytecodeHeader, ExportEntry, SectionEntry, SubsetInfoV1, TypeKind};
use vm_spec::error::ErrorCode;
use vm_spec::manifest::ContractDeployManifestV1;

/// One `LocalEntry` of a function (`FUNCTIONS` section, 12 bytes in the file).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalMeta {
    /// Offset from the frame base (already checked canonical, multiple of 8).
    pub offset: u32,
    /// Storage span: 8 for scalar/Unit, `align_up(TYPES[ty].size, 8)` for aggregates.
    pub size: u32,
    /// `TYPES` index of the local's type.
    pub ty: u32,
}

/// One record/enum field `(offset, ty)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldMeta {
    /// Offset from the aggregate start, validated aligned and in bounds.
    pub offset: u32,
    /// `TYPES` index of the field type.
    pub ty: u32,
}

/// One enum variant: discriminant plus its fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariantMeta {
    /// Discriminant (validated unique and fitting `tag_size` bytes; `u64` for
    /// 8-byte tags and `0` for tagless enums).
    pub discriminant: u64,
    /// Fields of this variant.
    pub fields: Vec<FieldMeta>,
}

/// Kind-specific layout decoded from a `TYPES` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeLayout {
    /// `Unit`, `Bool`, `Int`, or `Ref` (no kind-specific payload).
    Scalar,
    /// `Record`: ordered fields.
    Record {
        /// Fields in table order.
        fields: Vec<FieldMeta>,
    },
    /// `Enum`: discriminant tag plus per-variant fields.
    Enum {
        /// Byte offset of the discriminant tag from the enum start.
        tag_offset: u32,
        /// Tag width in bytes (`0`, `1`, `2`, `4`, or `8`).
        tag_size: u8,
        /// Variants in table order.
        variants: Vec<VariantMeta>,
    },
    /// `Array`: fixed-size element array.
    Array {
        /// `TYPES` index of the element type.
        elem_ty: u32,
        /// Element count.
        count: u32,
        /// Bytes per element.
        elem_stride: u32,
    },
}

/// One decoded `TYPES` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeMeta {
    /// Entry kind.
    pub kind: TypeKind,
    /// Raw flags byte (bit0 = signed, `Int` only; others zero).
    pub flags: u8,
    /// Total size in bytes.
    pub size: u32,
    /// Alignment in bytes (power of two in `{1,2,4,8}`).
    pub align: u32,
    /// Decoded layout payload.
    pub layout: TypeLayout,
}

/// One decoded `CONSTS` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConstMeta {
    /// `TYPES` index (validated scalar kind).
    pub ty: u32,
    /// Canonical 64-bit slot bits (validated against `ty`).
    pub value: u64,
}

/// One decoded `STATICS` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticMeta {
    /// Alignment (power of two in `{1,2,4,8}`).
    pub align: u32,
    /// Offset relative to the ReadOnly region's data base.
    pub offset: u32,
    /// Byte length of the initializer.
    pub size: u32,
    /// Byte offset of the initializer inside the `STATICS` section payload.
    pub data_offset: u32,
}

/// One decoded `FUNCTIONS` entry: frame shape plus code slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionMeta {
    /// Byte offset into the `CODE` section.
    pub code_offset: u32,
    /// Byte length of this function's code slice (> 0).
    pub code_len: u32,
    /// Number of leading locals that are parameters (`<= local_count`).
    pub param_count: u32,
    /// Total local count.
    pub local_count: u32,
    /// Total local-storage bytes (`== sum(local.size)`).
    pub local_bytes: u32,
    /// Scratch temp-block bytes (validated to cover aggregate producers).
    pub temp_bytes: u32,
    /// Declared max operand-stack depth in slots (validated to cover the
    /// reachable maximum).
    pub max_stack: u32,
    /// Declared max simultaneous `WithStorage` blocks.
    pub max_storage_depth: u32,
    /// `TYPES` index of the return type.
    pub return_ty: u32,
    /// Local entries in index order.
    pub locals: Vec<LocalMeta>,
}

/// A structurally validated `.rvm` container.
///
/// Produced only by [`crate::validate`] / [`crate::validate_with_limits`].
/// The interpreter may trust the static invariants recorded here (indices,
/// layouts, branch targets, stack discipline) but must still enforce every
/// dynamic check (gas, memory regions, traps) — see `docs/design/trust-model.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedProgram<'a> {
    /// Parsed 28-byte header (magic/version/abi/profile/flags already checked).
    pub header: BytecodeHeader,
    /// Section directory entries in canonical order.
    pub section_entries: Vec<SectionEntry>,
    /// Raw `FUNCTIONS` section payload.
    pub functions_bytes: &'a [u8],
    /// Raw `TYPES` section payload.
    pub types_bytes: &'a [u8],
    /// Raw `CONSTS` section payload.
    pub consts_bytes: &'a [u8],
    /// Raw `STATICS` section payload.
    pub statics_bytes: &'a [u8],
    /// Raw `CODE` section payload.
    pub code_bytes: &'a [u8],
    /// Raw `EXPORTS` section payload.
    pub exports_bytes: &'a [u8],
    /// Parsed mandatory `EXPORTS` table (host-callable entry points).
    pub exports: Vec<ExportEntry>,
    /// Parsed `SUBSET` section (exactly the v1 profile).
    pub subset: SubsetInfoV1,
    /// Raw embedded `MANIFEST` bytes, if the container carried one.
    pub manifest_bytes: Option<&'a [u8]>,
    /// Decoded embedded manifest, if present (structure, v1 fields and
    /// entry-point ranges checked; `bytecode_hash` equality is checked by
    /// [`crate::validate_manifest`] because this crate has no hash dependency).
    pub manifest: Option<ContractDeployManifestV1>,
    /// Number of `TYPES` entries.
    pub type_count: u32,
    /// Number of `CONSTS` entries.
    pub const_count: u32,
    /// Number of `STATICS` entries.
    pub static_count: u32,
    /// Number of `FUNCTIONS` entries.
    pub function_count: u32,
    /// Decoded type table.
    pub types: Vec<TypeMeta>,
    /// Decoded function table.
    pub functions: Vec<FunctionMeta>,
    /// Decoded constant pool.
    pub constants: Vec<ConstMeta>,
    /// Decoded static table.
    pub statics: Vec<StaticMeta>,
}

impl<'a> ValidatedProgram<'a> {
    /// Function metadata by index.
    pub fn function(&self, index: u32) -> Option<&FunctionMeta> {
        self.functions.get(index as usize)
    }

    /// The code slice of function `index` inside the container's `CODE` section.
    pub fn function_code(&self, index: u32) -> Option<&'a [u8]> {
        let f = self.functions.get(index as usize)?;
        let start = f.code_offset as usize;
        let end = start.checked_add(f.code_len as usize)?;
        self.code_bytes.get(start..end)
    }

    /// Type metadata by index.
    pub fn type_of(&self, index: u32) -> Option<&TypeMeta> {
        self.types.get(index as usize)
    }

    /// Constant-pool entry by index.
    pub fn constant(&self, index: u32) -> Option<&ConstMeta> {
        self.constants.get(index as usize)
    }

    /// Static metadata by index.
    pub fn static_of(&self, index: u32) -> Option<&StaticMeta> {
        self.statics.get(index as usize)
    }

    /// Entry points declared by an embedded manifest (empty when absent).
    pub fn entry_points(&self) -> &[u32] {
        match &self.manifest {
            Some(m) => m.entry_points.as_slice(),
            None => &[],
        }
    }

    /// Exported entry-point table from the hashed `.rvm` `EXPORTS` section.
    pub fn exports(&self) -> &[ExportEntry] {
        self.exports.as_slice()
    }

    /// `FUNCTIONS` indices exported by `EXPORTS`, in selector order.
    /// (The manifest's `entry_points` is a validated mirror of this list.)
    pub fn exported_function_indices(&self) -> Vec<u32> {
        let mut out = Vec::with_capacity(self.exports.len());
        for entry in self.exports.iter() {
            out.push(entry.func_idx);
        }
        out
    }

    /// Validate a manifest (embedded or externally attached) against this
    /// program's function count and the supplied canonical bytecode hash.
    pub fn check_manifest(
        &self,
        manifest: &ContractDeployManifestV1,
        bytecode_hash: &[u8; 32],
    ) -> Result<(), ErrorCode> {
        crate::validate_manifest_for_program(manifest, bytecode_hash, self.function_count)
    }
}
