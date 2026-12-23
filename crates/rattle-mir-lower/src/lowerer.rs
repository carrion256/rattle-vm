//! The MIR to .rvm lowering pipeline (docs/design/lowering.md sections 4–7).
//!
//! The caller (crate::lower) has already checked the target profile, numeric
//! limits and the v1 subset gate. This module resolves concrete types and
//! Rattle layout rules, emits the canonical FUNCTIONS/TYPES/CONSTS/STATICS/
//! CODE/SUBSET/EXPORTS sections, and returns metadata for the deploy tooling.
//!
//! What is trusted here: well-formed bytecode emission. The refinement theorem
//! (MIR semantics preserved) is post-v1 (docs/design/trust-model.md).
//! vm-validate re-checks the container at deploy.

use std::collections::{BTreeMap, BTreeSet};

use vm_spec::bytecode::{ExportEntry, TypeKind};
use vm_spec::limits::{
    ResourceLimits, MAX_FIELDS_PER_TYPE_V1, MAX_PARAMS_PER_FUNCTION_V1, MAX_SWITCH_ENTRIES_V1,
    MAX_SWITCH_TOTAL_KEYS_V1, MAX_TYPE_DEPTH_V1,
};
use vm_spec::manifest::ProofStatus;
use vm_spec::opcodes::{ArithMode, ArithType, Opcode};

use crate::encode::{
    ins_abort, ins_address_of, ins_align_of, ins_alloc_storage, ins_call, ins_construct,
    ins_extract, ins_free_storage, ins_get_local, ins_load, ins_op, ins_op_u32_u32, ins_push_const,
    ins_push_static, ins_return, ins_set_local, ins_size_of, ins_store, ins_syscall, ins_ty_mode,
    ins_unreachable, ins_variant_at, ins_variant_of, switch_entries, write_u16_le, write_u32_le,
    write_u64_le, OperandRef, PlaceEnc, PlaceProjection, SwitchArm,
};
use crate::error::LowerError;
use crate::gate::{host_syscall_binding, MirKind, RejectionReason};
use crate::layout::{
    subset_v1, ArrayLayout, ConstEntry, EnumLayout, FieldLayout, FunctionMeta, LocalLayout,
    ProgramImage, StaticEntry, TypeDetail, TypeLayout, VariantLayout,
};
use crate::mir::{
    Body, Constant, Declaration, DeclarationKind, Function, FunctionRef, Generics, ItemId,
    MirProgram, Mode, Operand, Place, Projection, Rvalue, Statement, Static, Term, Ty,
    TypeDefinition,
};
use crate::{LoweredProgram, MAX_LOCALS_V1};

const RESOLUTION_DEPTH: u32 = 64;
const CONSTANT_DEPTH: u32 = 64;

fn malformed(context: impl Into<String>) -> LowerError {
    LowerError::Malformed(context.into())
}

fn gate(reason: RejectionReason, context: impl Into<String>) -> LowerError {
    LowerError::gate(reason, context)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Niche {
    offset: u32,
    bytes: u8,
    values: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TypeInfo {
    size: u32,
    align: u32,
    niche: Option<Niche>,
    inhabited: bool,
    depth: u32,
}

impl TypeInfo {
    const fn scalar(size: u32, align: u32, niche: Option<Niche>) -> Self {
        TypeInfo {
            size,
            align,
            niche,
            inhabited: true,
            depth: 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Rty {
    Unit,
    Bool,
    Usize,
    Isize,
    RawPointer,
    NonNull,
    Int { bits: u32, signed: bool },
    Array(Box<Rty>, u32),
    Named(ItemId, Vec<Rterm>),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Rterm {
    Type(Box<Rty>),
    Const(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FieldInfo {
    ty: u32,
    info: TypeInfo,
}

#[derive(Debug, Clone)]
struct Case {
    order: Vec<usize>,
    offsets: Vec<u32>,
    size: u32,
    align: u32,
    inhabited: bool,
    niche: Option<Niche>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fixup {
    operand_offset: usize,
    label: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    Block { label: u32, reached: bool },
    Loop { label: u32 },
    WithStorage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum InsFlow {
    Fallthrough,
    Jump(u32),
    CondJump(u32),
    Switch(Vec<u32>),
    Terminate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EmittedInsn {
    offset: u32,
    pops: u32,
    pushes: u32,
    storage_delta: i8,
    flow: InsFlow,
}

#[derive(Debug)]
struct FuncState {
    code: Vec<u8>,
    insns: Vec<EmittedInsn>,
    labels: BTreeMap<u32, usize>,
    next_label: u32,
    fixups: Vec<Fixup>,
    scopes: Vec<Scope>,
    max_storage_depth: u32,
    temp_bytes: u32,
    switch_keys_total: u32,
    local_types: Vec<Rty>,
    local_type_indices: Vec<u32>,
    return_ty: Rty,
}

impl FuncState {
    fn new(local_types: Vec<Rty>, local_type_indices: Vec<u32>, return_ty: Rty) -> Self {
        FuncState {
            code: Vec::new(),
            insns: Vec::new(),
            labels: BTreeMap::new(),
            next_label: 0,
            fixups: Vec::new(),
            scopes: Vec::new(),
            max_storage_depth: 0,
            temp_bytes: 0,
            switch_keys_total: 0,
            local_types,
            local_type_indices,
            return_ty,
        }
    }
}

struct Lowerer<'a> {
    declarations: BTreeMap<ItemId, &'a Declaration>,
    limits: ResourceLimits,
    types: Vec<TypeLayout>,
    infos: Vec<TypeInfo>,
    keys: Vec<Rty>,
    type_index: BTreeMap<Rty, u32>,
    in_progress: BTreeSet<Rty>,
    consts: Vec<ConstEntry>,
    const_index: BTreeMap<(u32, u64), u32>,
    functions_order: Vec<&'a Function>,
    fn_index: BTreeMap<ItemId, u32>,
    statics_order: Vec<&'a Static>,
    static_index: BTreeMap<ItemId, u32>,
}

pub(crate) fn lower_program(program: &MirProgram) -> Result<LoweredProgram, LowerError> {
    let mut declarations: BTreeMap<ItemId, &Declaration> = BTreeMap::new();
    for declaration in &program.declarations {
        if matches!(declaration.kind, DeclarationKind::Type(_)) {
            declarations.insert(declaration.id, declaration);
        }
    }

    let mut by_id: BTreeMap<ItemId, Vec<&Function>> = BTreeMap::new();
    for function in &program.functions {
        by_id.entry(function.id).or_default().push(function);
    }
    if program.roots.is_empty() {
        return Err(malformed(
            "entry points: at least one root is required by the mandatory EXPORTS table",
        ));
    }
    for &root in &program.roots {
        unique_function(&by_id, root, "entry point")?;
    }

    let mut reachable: BTreeSet<ItemId> = BTreeSet::new();
    let mut work: Vec<ItemId> = program.roots.clone();
    while let Some(id) = work.pop() {
        if !reachable.insert(id) {
            continue;
        }
        let function = unique_function(&by_id, id, "reachable function")?;
        let mut callees: Vec<ItemId> = Vec::new();
        collect_callees(&function.body, &mut callees);
        for callee in callees {
            unique_function(&by_id, callee, "callee")?;
            work.push(callee);
        }
    }
    let mut functions_order: Vec<&Function> = reachable
        .iter()
        .filter_map(|id| by_id.get(id).and_then(|v| v.first()).copied())
        .collect();
    functions_order.sort_by(|a, b| {
        a.name
            .as_bytes()
            .cmp(b.name.as_bytes())
            .then(a.id.cmp(&b.id))
    });
    let mut fn_index: BTreeMap<ItemId, u32> = BTreeMap::new();
    for (index, function) in functions_order.iter().enumerate() {
        fn_index.insert(function.id, index as u32);
    }

    let mut static_by_id: BTreeMap<ItemId, &Static> = BTreeMap::new();
    for declaration in &program.declarations {
        if let DeclarationKind::Static(static_decl) = &declaration.kind {
            if static_by_id.insert(static_decl.id, static_decl).is_some() {
                return Err(malformed(format!(
                    "static declaration id {} is ambiguous",
                    static_decl.id
                )));
            }
        }
    }
    let mut referenced_statics: BTreeSet<ItemId> = BTreeSet::new();
    for function in &functions_order {
        collect_static_pointers(&function.body, &mut referenced_statics);
    }
    for &id in &referenced_statics {
        if !static_by_id.contains_key(&id) {
            return Err(malformed(format!(
                "static pointer names unknown static declaration {id}"
            )));
        }
    }
    let mut statics_order: Vec<&Static> = referenced_statics
        .iter()
        .filter_map(|id| static_by_id.get(id).copied())
        .collect();
    statics_order.sort_by(|a, b| {
        a.name
            .as_bytes()
            .cmp(b.name.as_bytes())
            .then(a.id.cmp(&b.id))
    });
    let mut static_index: BTreeMap<ItemId, u32> = BTreeMap::new();
    for (index, static_decl) in statics_order.iter().enumerate() {
        static_index.insert(static_decl.id, index as u32);
    }

    let mut lowerer = Lowerer {
        declarations,
        limits: ResourceLimits::default_limits(),
        types: Vec::new(),
        infos: Vec::new(),
        keys: Vec::new(),
        type_index: BTreeMap::new(),
        in_progress: BTreeSet::new(),
        consts: Vec::new(),
        const_index: BTreeMap::new(),
        functions_order,
        fn_index,
        statics_order,
        static_index,
    };

    // All function signatures first, in canonical function order, then body
    // types as canonical code emission encounters them (lowering.md 5.6).
    for function in lowerer.functions_order.clone() {
        for &ty in &function.parameters {
            let resolved = lowerer.resolve_ty(ty, &function.generics, 0)?;
            let _ = lowerer.intern_type(&resolved)?;
        }
        let result = lowerer.resolve_ty(function.result, &function.generics, 0)?;
        let _ = lowerer.intern_type(&result)?;
        for &ty in &function.variables {
            let resolved = lowerer.resolve_ty(ty, &function.generics, 0)?;
            let _ = lowerer.intern_type(&resolved)?;
        }
    }

    let mut metas: Vec<FunctionMeta> = Vec::new();
    let mut code: Vec<u8> = Vec::new();
    for function in lowerer.functions_order.clone() {
        let (mut meta, function_code) = lowerer.emit_function(function)?;
        if !code.is_empty() {
            meta.code_offset = u32::try_from(code.len())
                .map_err(|_| LowerError::limit("code_bytes", u64::MAX, u32::MAX as u64))?;
        }
        code.extend_from_slice(&function_code);
        metas.push(meta);
    }

    let mut statics: Vec<StaticEntry> = Vec::new();
    let mut running_static_end: u64 = 0;
    for static_decl in lowerer.statics_order.clone() {
        let mut entry = lowerer.encode_static(static_decl)?;
        let offset = align_up_u64(running_static_end, entry.align as u64)?;
        entry.offset = u32::try_from(offset)
            .map_err(|_| LowerError::limit("static_bytes", offset, u32::MAX as u64))?;
        running_static_end = offset.checked_add(entry.size as u64).ok_or_else(|| {
            LowerError::limit("static_bytes", u64::MAX, lowerer.limits.max_memory_bytes)
        })?;
        if running_static_end > lowerer.limits.max_memory_bytes {
            return Err(LowerError::limit(
                "static_bytes",
                running_static_end,
                lowerer.limits.max_memory_bytes,
            ));
        }
        statics.push(entry);
    }

    let mut entry_points: Vec<u32> = program
        .roots
        .iter()
        .filter_map(|id| lowerer.fn_index.get(id).copied())
        .collect();
    entry_points.sort_unstable();
    entry_points.dedup();
    if entry_points.is_empty() {
        return Err(malformed("entry points resolved to no exported function"));
    }
    if entry_points.len() as u64 > lowerer.limits.max_exports as u64 {
        return Err(LowerError::limit(
            "exports",
            entry_points.len() as u64,
            lowerer.limits.max_exports as u64,
        ));
    }
    let exports: Vec<ExportEntry> = entry_points
        .iter()
        .enumerate()
        .map(|(selector, &func_idx)| ExportEntry {
            selector_id: selector as u32,
            func_idx,
            flags: 0,
        })
        .collect();

    let image = ProgramImage {
        functions: metas,
        types: lowerer.types,
        consts: lowerer.consts,
        statics,
        code,
        subset: subset_v1(),
        exports,
    };
    let encoded_len = image.encode().len() as u64;
    if encoded_len > lowerer.limits.max_bytecode_bytes {
        return Err(LowerError::limit(
            "bytecode_bytes",
            encoded_len,
            lowerer.limits.max_bytecode_bytes,
        ));
    }

    Ok(LoweredProgram {
        image,
        entry_points,
        proof_status: ProofStatus::Unproven,
    })
}

fn unique_function<'a>(
    by_id: &BTreeMap<ItemId, Vec<&'a Function>>,
    id: ItemId,
    context: &str,
) -> Result<&'a Function, LowerError> {
    match by_id.get(&id) {
        Some(functions) if functions.len() == 1 => Ok(functions[0]),
        Some(_) => Err(gate(
            RejectionReason::GenericNotEliminated,
            format!("{context}: function item id {id} is ambiguous after specialization"),
        )),
        None => Err(malformed(format!(
            "{context}: function item id {id} does not name a function"
        ))),
    }
}

fn collect_callees(body: &[Statement], out: &mut Vec<ItemId>) {
    for statement in body {
        match statement {
            Statement::Call(_, FunctionRef::Function(id, _), _) => out.push(*id),
            Statement::WithStorage(_, _, nested)
            | Statement::WithWitness(_, _, _, _, nested)
            | Statement::Block(nested)
            | Statement::Loop(nested) => collect_callees(nested, out),
            Statement::Cond(_, then_body, else_body) => {
                collect_callees(then_body, out);
                collect_callees(else_body, out);
            }
            Statement::Switch(_, arms, otherwise) => {
                for arm in arms {
                    collect_callees(&arm.body, out);
                }
                collect_callees(otherwise, out);
            }
            _ => {}
        }
    }
}

fn collect_static_pointers(body: &[Statement], out: &mut BTreeSet<ItemId>) {
    for statement in body {
        match statement {
            Statement::Assign(_, Rvalue::StaticPointer(id)) => {
                out.insert(*id);
            }
            Statement::WithStorage(_, _, nested)
            | Statement::WithWitness(_, _, _, _, nested)
            | Statement::Block(nested)
            | Statement::Loop(nested) => collect_static_pointers(nested, out),
            Statement::Cond(_, then_body, else_body) => {
                collect_static_pointers(then_body, out);
                collect_static_pointers(else_body, out);
            }
            Statement::Switch(_, arms, otherwise) => {
                for arm in arms {
                    collect_static_pointers(&arm.body, out);
                }
                collect_static_pointers(otherwise, out);
            }
            _ => {}
        }
    }
}

fn align_up_u64(value: u64, align: u64) -> Result<u64, LowerError> {
    if align == 0 {
        return Ok(value);
    }
    let rem = value % align;
    if rem == 0 {
        Ok(value)
    } else {
        value
            .checked_add(align - rem)
            .ok_or_else(|| LowerError::limit("layout_bytes", u64::MAX, u32::MAX as u64))
    }
}

fn round_up_u32(value: u32, align: u32) -> Result<u32, LowerError> {
    let result = align_up_u64(value as u64, align as u64)?;
    u32::try_from(result).map_err(|_| LowerError::limit("layout_bytes", result, u32::MAX as u64))
}

fn next_label(state: &mut FuncState) -> u32 {
    let id = state.next_label;
    state.next_label += 1;
    id
}

fn bind_label(state: &mut FuncState, label: u32) {
    state.labels.insert(label, state.code.len());
}

fn record(
    state: &mut FuncState,
    offset: u32,
    pops: u32,
    pushes: u32,
    storage_delta: i8,
    flow: InsFlow,
) {
    state.insns.push(EmittedInsn {
        offset,
        pops,
        pushes,
        storage_delta,
        flow,
    });
}

fn emit_branch(state: &mut FuncState, opcode: Opcode, label: u32) {
    let offset = state.code.len() as u32;
    ins_op(&mut state.code, opcode);
    let operand_offset = state.code.len();
    write_u32_le(&mut state.code, 0);
    state.fixups.push(Fixup {
        operand_offset,
        label,
    });
    let (pops, flow) = match opcode {
        Opcode::JumpIfZero => (1, InsFlow::CondJump(label)),
        _ => (0, InsFlow::Jump(label)),
    };
    record(state, offset, pops, 0, 0, flow);
}

fn emit_jump(state: &mut FuncState, label: u32) {
    emit_branch(state, Opcode::Jump, label);
}

fn emit_free_storage(state: &mut FuncState) {
    let offset = state.code.len() as u32;
    ins_free_storage(&mut state.code);
    record(state, offset, 0, 0, -1, InsFlow::Fallthrough);
}

fn note_temp(state: &mut FuncState, size: u32, limits: &ResourceLimits) -> Result<(), LowerError> {
    if size == 0 {
        return Ok(());
    }
    let padded = align_up_u64(size as u64, 8)?;
    if padded > limits.max_stack_bytes {
        return Err(LowerError::limit(
            "temp_bytes",
            padded,
            limits.max_stack_bytes,
        ));
    }
    state.temp_bytes = state.temp_bytes.max(padded as u32);
    Ok(())
}

fn order_for(
    orders: &[Vec<u32>],
    variant: usize,
    field_count: usize,
) -> Result<Vec<usize>, LowerError> {
    let Some(order) = orders.get(variant).filter(|order| !order.is_empty()) else {
        return Ok((0..field_count).collect());
    };
    if order.len() != field_count {
        return Err(malformed(format!(
            "variant {variant}: repr field order has {} entries, field count is {field_count}",
            order.len()
        )));
    }
    let mut seen: Vec<bool> = vec![false; field_count];
    let mut out: Vec<usize> = Vec::with_capacity(field_count);
    for &field in order {
        let field = field as usize;
        if field >= field_count || seen[field] {
            return Err(malformed(format!(
                "variant {variant}: repr field order is not a permutation"
            )));
        }
        seen[field] = true;
        out.push(field);
    }
    Ok(out)
}

fn place_fields(
    fields: &[FieldInfo],
    order: &[usize],
    base: u32,
) -> Result<(Vec<u32>, u32), LowerError> {
    let mut offsets = vec![0u32; fields.len()];
    let mut cursor = base;
    for &field_number in order {
        let field = fields
            .get(field_number)
            .ok_or_else(|| malformed(format!("field order names invalid field {field_number}")))?;
        let offset = round_up_u32(cursor, field.info.align)?;
        cursor = offset
            .checked_add(field.info.size)
            .ok_or_else(|| LowerError::limit("layout_bytes", u64::MAX, u32::MAX as u64))?;
        if offset % field.info.align != 0 {
            return Err(gate(
                RejectionReason::LayoutNotRepresentable,
                "packed field offset is not naturally aligned",
            ));
        }
        offsets[field_number] = offset;
    }
    Ok((offsets, cursor))
}

fn best_niche(size: u32, fields: &[FieldInfo], offsets: &[u32]) -> Option<Niche> {
    let mut best: Option<Niche> = None;
    for (index, field) in fields.iter().enumerate() {
        let Some(niche) = field.info.niche else {
            continue;
        };
        let offset = offsets.get(index)?.checked_add(niche.offset)?;
        if (offset as u64) + (niche.bytes as u64) > size as u64 {
            continue;
        }
        let moved = Niche {
            offset,
            bytes: niche.bytes,
            values: niche.values,
        };
        let replace = match best {
            None => true,
            Some(previous) => niche.values > previous.values,
        };
        if replace {
            best = Some(moved);
        }
    }
    best
}

fn case_of(fields: &[FieldInfo], order: &[usize], repr_align: u64) -> Result<Case, LowerError> {
    let (offsets, field_end) = place_fields(fields, order, 0)?;
    let mut align = repr_align.max(1);
    for field in fields {
        align = align.max(field.info.align as u64);
    }
    if align > u32::MAX as u64 {
        return Err(gate(
            RejectionReason::LayoutNotRepresentable,
            "record alignment is too large",
        ));
    }
    let align = align as u32;
    let size = round_up_u32(field_end, align)?;
    let inhabited = fields.iter().all(|field| field.info.inhabited);
    let niche = best_niche(size, fields, &offsets);
    Ok(Case {
        order: order.to_vec(),
        offsets,
        size,
        align,
        inhabited,
        niche,
    })
}

fn child_depth(fields: &[FieldInfo]) -> u32 {
    fields
        .iter()
        .map(|field| field.info.depth)
        .max()
        .unwrap_or(1)
        .saturating_add(1)
}

fn takes_no_room(info: &TypeInfo) -> bool {
    info.size == 0 && info.align == 1
}

fn fits_discriminant(discriminant: i64, bits: u32, signed: Option<bool>) -> bool {
    if bits == 0 {
        return discriminant == 0;
    }
    if bits == 64 {
        return match signed {
            Some(false) => discriminant >= 0,
            _ => true,
        };
    }
    let modulo_max = (1u128 << bits) - 1;
    let d = discriminant as i128;
    let signed_min = -(1i128 << (bits - 1));
    match signed {
        Some(false) => d >= 0 && (d as u128) <= modulo_max,
        Some(true) => {
            let signed_max = (1i128 << (bits - 1)) - 1;
            d >= signed_min && d <= signed_max
        }
        None => {
            if d < 0 {
                d >= signed_min
            } else {
                (d as u128) <= modulo_max
            }
        }
    }
}

fn narrowest_tag(discriminants: &[i64]) -> u32 {
    for size in [1u32, 2, 4] {
        if discriminants
            .iter()
            .all(|discriminant| fits_discriminant(*discriminant, size * 8, None))
        {
            return size;
        }
    }
    8
}

fn masked_discriminant(discriminant: i64, tag_size: u32) -> u64 {
    if tag_size == 8 {
        discriminant as u64
    } else {
        (discriminant as u64) & ((1u64 << (8 * tag_size)) - 1)
    }
}

fn int_align(size: u32) -> u32 {
    size.min(8)
}

struct FrontPlan {
    size: u32,
    align: u32,
    offsets: Vec<Vec<u32>>,
    remaining_niche: Option<Niche>,
}

fn front_plan(
    cases: &[Case],
    fields: &[Vec<FieldInfo>],
    present: &[usize],
    tag_size: u32,
) -> Result<FrontPlan, LowerError> {
    let mut align = int_align(tag_size);
    let mut field_end = tag_size;
    let mut offsets: Vec<Vec<u32>> = Vec::new();
    let mut remaining_niche: Option<Niche> = None;
    for &case_index in present {
        let case = cases
            .get(case_index)
            .ok_or_else(|| malformed("missing enum case"))?;
        let variant_fields = fields
            .get(case_index)
            .ok_or_else(|| malformed("missing fields"))?;
        let (variant_offsets, end) = place_fields(variant_fields, &case.order, tag_size)?;
        align = align.max(case.align);
        field_end = field_end.max(end);
        if let Some(niche) = best_niche(end, variant_fields, &variant_offsets) {
            let replace = match remaining_niche {
                None => true,
                Some(previous) => niche.values > previous.values,
            };
            if replace {
                remaining_niche = Some(niche);
            }
        }
        offsets.push(variant_offsets);
    }
    let size = round_up_u32(field_end.max(tag_size), align)?;
    Ok(FrontPlan {
        size,
        align,
        offsets,
        remaining_niche,
    })
}

fn niche_plan(
    cases: &[Case],
    fields: &[Vec<FieldInfo>],
    present: &[usize],
) -> Option<(u32, u32, u64)> {
    if present.is_empty() {
        return None;
    }
    let mut host = present[0];
    for &candidate in present {
        if cases.get(candidate)?.size >= cases.get(host)?.size {
            host = candidate;
        }
    }
    let gap = cases.get(host)?.niche?;
    let guests = present.len() as u64 - 1;
    if gap.values < guests {
        return None;
    }
    let gap_end = (gap.offset as u64) + gap.bytes as u64;
    for &guest in present {
        if guest == host {
            continue;
        }
        if cases.get(guest)?.size > cases.get(host)?.size {
            return None;
        }
        let fields = fields.get(guest)?;
        for (index, field) in fields.iter().enumerate() {
            let start = cases.get(guest)?.offsets.get(index).copied()? as u64;
            let end = start + field.info.size as u64;
            if start < end && start < gap_end && (gap.offset as u64) < end {
                return None;
            }
        }
    }
    let align = present.iter().try_fold(1u32, |align, &index| {
        Some(align.max(cases.get(index)?.align))
    })?;
    Some((cases.get(host)?.size, align, gap.values - guests))
}

fn opcode_for_unary(op: &crate::mir::UnaryOp) -> Result<Opcode, LowerError> {
    match op {
        crate::mir::UnaryOp::Neg => Ok(Opcode::UnaryNeg),
        crate::mir::UnaryOp::Not => Ok(Opcode::UnaryNot),
        crate::mir::UnaryOp::Abs(_) => Ok(Opcode::UnaryAbs),
        crate::mir::UnaryOp::LeadingZeros => Ok(Opcode::UnaryLeadingZeros),
        crate::mir::UnaryOp::TrailingZeros => Ok(Opcode::UnaryTrailingZeros),
        crate::mir::UnaryOp::CountOnes => Ok(Opcode::UnaryCountOnes),
        crate::mir::UnaryOp::SwapBytes => Ok(Opcode::UnarySwapBytes),
        crate::mir::UnaryOp::ReverseBits => Ok(Opcode::UnaryReverseBits),
        _ => {
            let reason = match MirKind::Unary(op.kind()).accepts_v1() {
                Ok(()) => RejectionReason::NotInAllowlist,
                Err(reason) => reason,
            };
            Err(gate(reason, "unary operator has no v1 encoding"))
        }
    }
}

fn opcode_for_binary(op: &crate::mir::BinaryOp, ref_equality: bool) -> Result<Opcode, LowerError> {
    match op {
        crate::mir::BinaryOp::Add(_) => Ok(Opcode::BinaryAdd),
        crate::mir::BinaryOp::Sub(_) => Ok(Opcode::BinarySub),
        crate::mir::BinaryOp::Mul(_) => Ok(Opcode::BinaryMul),
        crate::mir::BinaryOp::Div(_) => Ok(Opcode::BinaryDiv),
        crate::mir::BinaryOp::Rem(_) => Ok(Opcode::BinaryRem),
        crate::mir::BinaryOp::Min(_) => Ok(Opcode::BinaryMin),
        crate::mir::BinaryOp::Max(_) => Ok(Opcode::BinaryMax),
        crate::mir::BinaryOp::BitAnd => Ok(Opcode::BinaryBitAnd),
        crate::mir::BinaryOp::BitOr => Ok(Opcode::BinaryBitOr),
        crate::mir::BinaryOp::BitXor => Ok(Opcode::BinaryBitXor),
        crate::mir::BinaryOp::BitNand => Ok(Opcode::BinaryBitNand),
        crate::mir::BinaryOp::Shl(_) => Ok(Opcode::BinaryShl),
        crate::mir::BinaryOp::Shr(_) => Ok(Opcode::BinaryShr),
        crate::mir::BinaryOp::RotateLeft => Ok(Opcode::BinaryRotateLeft),
        crate::mir::BinaryOp::RotateRight => Ok(Opcode::BinaryRotateRight),
        crate::mir::BinaryOp::BitDeposit => Ok(Opcode::BinaryBitDeposit),
        crate::mir::BinaryOp::BitExtract => Ok(Opcode::BinaryBitExtract),
        crate::mir::BinaryOp::CarrylessMul => Ok(Opcode::BinaryCarrylessMul),
        crate::mir::BinaryOp::Eq => {
            if ref_equality {
                Ok(Opcode::PtrEq)
            } else {
                Ok(Opcode::BinaryEq)
            }
        }
        crate::mir::BinaryOp::Ne => {
            if ref_equality {
                Ok(Opcode::PtrNe)
            } else {
                Ok(Opcode::BinaryNe)
            }
        }
        crate::mir::BinaryOp::Lt => Ok(Opcode::BinaryLt),
        crate::mir::BinaryOp::Le => Ok(Opcode::BinaryLe),
        crate::mir::BinaryOp::Gt => Ok(Opcode::BinaryGt),
        crate::mir::BinaryOp::Ge => Ok(Opcode::BinaryGe),
        crate::mir::BinaryOp::ThreeWay => Ok(Opcode::BinaryThreeWay),
        _ => {
            let reason = match MirKind::Binary(op.kind()).accepts_v1() {
                Ok(()) => RejectionReason::NotInAllowlist,
                Err(reason) => reason,
            };
            Err(gate(reason, "binary operator has no v1 encoding"))
        }
    }
}

impl<'a> Lowerer<'a> {
    fn resolve_ty(&self, ty: Ty, generics: &Generics, depth: u32) -> Result<Rty, LowerError> {
        if depth > RESOLUTION_DEPTH {
            return Err(gate(
                RejectionReason::GenericNotEliminated,
                "generic type resolution exceeds bounded depth",
            ));
        }
        match ty {
            Ty::Unit => Ok(Rty::Unit),
            Ty::Bool => Ok(Rty::Bool),
            Ty::Usize => Ok(Rty::Usize),
            Ty::Isize => Ok(Rty::Isize),
            Ty::RawPointer => Ok(Rty::RawPointer),
            Ty::NonNull => Ok(Rty::NonNull),
            Ty::Int(int_ty) => {
                if int_ty.width_bits() > 64 {
                    Err(gate(
                        RejectionReason::Int128,
                        format!("128-bit integer type {int_ty:?}"),
                    ))
                } else {
                    Ok(Rty::Int {
                        bits: int_ty.width_bits(),
                        signed: int_ty.is_signed(),
                    })
                }
            }
            Ty::Float(_) | Ty::MaybeNan(_) => {
                Err(gate(RejectionReason::Floats, format!("float type {ty:?}")))
            }
            Ty::Term(index) => self.resolve_term_ty(index, generics, depth),
        }
    }

    fn resolve_const_term(&self, index: u32, generics: &Generics) -> Result<u64, LowerError> {
        match generics.term_at(index) {
            Some(Term::Const(value)) => Ok(*value),
            other => Err(gate(
                RejectionReason::GenericNotEliminated,
                format!("generic constant term {index} does not resolve to Const: {other:?}"),
            )),
        }
    }

    fn resolve_term_ty(
        &self,
        index: u32,
        generics: &Generics,
        depth: u32,
    ) -> Result<Rty, LowerError> {
        if depth > RESOLUTION_DEPTH {
            return Err(gate(
                RejectionReason::GenericNotEliminated,
                format!("generic term {index} exceeds resolution depth"),
            ));
        }
        let term = generics.term_at(index).ok_or_else(|| {
            gate(
                RejectionReason::GenericNotEliminated,
                format!("generic type term {index} is unresolved"),
            )
        })?;
        match term {
            Term::Type(ty) => self.resolve_ty(*ty, generics, depth + 1),
            Term::FixedArray(ty, count) => {
                let element = self.resolve_ty(*ty, generics, depth + 1)?;
                let count = u32::try_from(*count)
                    .map_err(|_| LowerError::limit("fixed_array_len", *count, u32::MAX as u64))?;
                Ok(Rty::Array(Box::new(element), count))
            }
            Term::Array(element, length) => {
                let element = self.resolve_term_ty(*element, generics, depth + 1)?;
                let count = self.resolve_const_term(*length, generics)?;
                let count = u32::try_from(count)
                    .map_err(|_| LowerError::limit("fixed_array_len", count, u32::MAX as u64))?;
                Ok(Rty::Array(Box::new(element), count))
            }
            Term::Named(id, arguments) => {
                let mut resolved = Vec::new();
                for &argument in arguments {
                    resolved.push(self.resolve_term_key(argument, generics, depth + 1)?);
                }
                Ok(Rty::Named(*id, resolved))
            }
            Term::Const(_) => Err(gate(
                RejectionReason::GenericNotEliminated,
                format!("generic term {index} is a constant, not a type"),
            )),
            other => {
                let reason = match MirKind::Term(other.kind()).accepts_v1() {
                    Ok(()) => RejectionReason::GenericNotEliminated,
                    Err(reason) => reason,
                };
                Err(gate(
                    reason,
                    format!("generic term {index} is not a concrete type: {other:?}"),
                ))
            }
        }
    }

    fn resolve_term_key(
        &self,
        index: u32,
        generics: &Generics,
        depth: u32,
    ) -> Result<Rterm, LowerError> {
        if depth > RESOLUTION_DEPTH {
            return Err(gate(
                RejectionReason::GenericNotEliminated,
                format!("generic argument {index} exceeds resolution depth"),
            ));
        }
        match generics.term_at(index) {
            Some(Term::Const(value)) => Ok(Rterm::Const(*value)),
            Some(_) => {
                let ty = self.resolve_term_ty(index, generics, depth)?;
                Ok(Rterm::Type(Box::new(ty)))
            }
            None => Err(gate(
                RejectionReason::GenericNotEliminated,
                format!("generic argument {index} is unresolved"),
            )),
        }
    }

    fn intern_type(&mut self, ty: &Rty) -> Result<u32, LowerError> {
        if let Some(&index) = self.type_index.get(ty) {
            return Ok(index);
        }
        if !self.in_progress.insert(ty.clone()) {
            return Err(malformed(format!(
                "by-value type {ty:?} refers to itself recursively"
            )));
        }
        let (layout, info) = match ty {
            Rty::Unit => (TypeLayout::unit(), TypeInfo::scalar(0, 1, None)),
            Rty::Bool => (
                TypeLayout::bool_ty(),
                TypeInfo::scalar(
                    1,
                    1,
                    Some(Niche {
                        offset: 0,
                        bytes: 1,
                        values: 253,
                    }),
                ),
            ),
            Rty::Usize => (TypeLayout::int(32, false), TypeInfo::scalar(4, 4, None)),
            Rty::Isize => (TypeLayout::int(32, true), TypeInfo::scalar(4, 4, None)),
            Rty::RawPointer => (TypeLayout::ref_ty(), TypeInfo::scalar(4, 4, None)),
            Rty::NonNull => (
                TypeLayout::ref_ty(),
                TypeInfo::scalar(
                    4,
                    4,
                    Some(Niche {
                        offset: 0,
                        bytes: 1,
                        values: 1,
                    }),
                ),
            ),
            Rty::Int { bits, signed } => (
                TypeLayout::int(*bits, *signed),
                TypeInfo::scalar(*bits / 8, *bits / 8, None),
            ),
            Rty::Array(element, count) => {
                let element_index = self.intern_type(element)?;
                let element_info = *self
                    .infos
                    .get(element_index as usize)
                    .ok_or_else(|| malformed("array element type table index out of range"))?;
                let total = (*count as u64)
                    .checked_mul(element_info.size as u64)
                    .ok_or_else(|| LowerError::limit("layout_bytes", u64::MAX, u32::MAX as u64))?;
                let size = u32::try_from(total)
                    .map_err(|_| LowerError::limit("layout_bytes", total, u32::MAX as u64))?;
                (
                    TypeLayout {
                        kind: TypeKind::Array,
                        flags: 0,
                        size,
                        align: element_info.align,
                        detail: TypeDetail::Array(ArrayLayout {
                            elem_ty: element_index,
                            count: *count,
                            elem_stride: element_info.size,
                        }),
                    },
                    TypeInfo {
                        size,
                        align: element_info.align,
                        niche: None,
                        inhabited: *count == 0 || element_info.inhabited,
                        depth: element_info.depth.saturating_add(1),
                    },
                )
            }
            Rty::Named(id, arguments) => self.intern_named(*id, arguments)?,
        };
        if self.types.len() >= self.limits.max_types as usize {
            return Err(LowerError::limit(
                "types",
                self.types.len() as u64 + 1,
                self.limits.max_types as u64,
            ));
        }
        let cap = self
            .limits
            .max_bytecode_bytes
            .max(self.limits.max_heap_bytes);
        if info.size as u64 > cap {
            return Err(LowerError::limit("layout_bytes", info.size as u64, cap));
        }
        if !matches!(info.align, 1 | 2 | 4 | 8) {
            return Err(gate(
                RejectionReason::LayoutNotRepresentable,
                format!("type alignment {} is not 1/2/4/8", info.align),
            ));
        }
        if info.depth > MAX_TYPE_DEPTH_V1 {
            return Err(LowerError::limit(
                "type_depth",
                info.depth as u64,
                MAX_TYPE_DEPTH_V1 as u64,
            ));
        }
        let index = self.types.len() as u32;
        self.types.push(layout);
        self.infos.push(info);
        self.keys.push(ty.clone());
        self.type_index.insert(ty.clone(), index);
        self.in_progress.remove(ty);
        Ok(index)
    }

    fn intern_named(
        &mut self,
        id: ItemId,
        _arguments: &[Rterm],
    ) -> Result<(TypeLayout, TypeInfo), LowerError> {
        let declaration = self
            .declarations
            .get(&id)
            .copied()
            .ok_or_else(|| malformed(format!("type Named({id}) has no type declaration")))?;
        let definition = match &declaration.kind {
            DeclarationKind::Type(definition) => definition.clone(),
            _ => {
                return Err(malformed(format!(
                    "declaration {id} referenced as a type is not a Type"
                )))
            }
        };
        let mut fields: Vec<Vec<FieldInfo>> = Vec::new();
        for (variant, variant_fields) in definition.variants.iter().enumerate() {
            if variant_fields.len() as u64 > MAX_FIELDS_PER_TYPE_V1 as u64 {
                return Err(LowerError::limit(
                    "fields_per_type",
                    variant_fields.len() as u64,
                    MAX_FIELDS_PER_TYPE_V1 as u64,
                ));
            }
            let mut resolved_fields: Vec<FieldInfo> = Vec::new();
            for &ty in variant_fields {
                let resolved = self.resolve_ty(ty, &definition.generics, 0)?;
                let index = self.intern_type(&resolved)?;
                let info = *self.infos.get(index as usize).ok_or_else(|| {
                    malformed(format!("variant {variant}: field type not interned"))
                })?;
                resolved_fields.push(FieldInfo { ty: index, info });
            }
            fields.push(resolved_fields);
        }
        let depth = fields
            .iter()
            .map(|variant| child_depth(variant))
            .max()
            .unwrap_or(1);
        if definition.variants.is_empty() {
            return Ok((
                TypeLayout {
                    kind: TypeKind::Enum,
                    flags: 0,
                    size: 0,
                    align: 1,
                    detail: TypeDetail::Enum(EnumLayout {
                        tag_offset: 0,
                        tag_size: 0,
                        variants: Vec::new(),
                    }),
                },
                TypeInfo {
                    size: 0,
                    align: 1,
                    niche: None,
                    inhabited: false,
                    depth,
                },
            ));
        }

        if definition.variants.len() == 1 {
            let fields = fields
                .first()
                .cloned()
                .ok_or_else(|| malformed("record has no variant"))?;
            let order = order_for(&definition.repr.orders, 0, fields.len())?;
            let case = case_of(&fields, &order, definition.repr.align)?;
            let field_layouts = fields
                .iter()
                .enumerate()
                .map(|(number, field)| FieldLayout {
                    offset: case.offsets[number],
                    ty: field.ty,
                })
                .collect();
            let niche = if definition.hides_niche {
                None
            } else {
                case.niche
            };
            return Ok((
                TypeLayout {
                    kind: TypeKind::Record,
                    flags: 0,
                    size: case.size,
                    align: case.align,
                    detail: TypeDetail::Record(field_layouts),
                },
                TypeInfo {
                    size: case.size,
                    align: case.align,
                    niche,
                    inhabited: case.inhabited,
                    depth,
                },
            ));
        }

        self.intern_named_enum(&definition, fields, depth)
    }

    fn intern_named_enum(
        &mut self,
        definition: &TypeDefinition,
        fields: Vec<Vec<FieldInfo>>,
        depth: u32,
    ) -> Result<(TypeLayout, TypeInfo), LowerError> {
        let mut cases: Vec<Case> = Vec::new();
        for (variant, variant_fields) in fields.iter().enumerate() {
            let order = order_for(&definition.repr.orders, variant, variant_fields.len())?;
            cases.push(case_of(variant_fields, &order, definition.repr.align)?);
        }
        let mut present: Vec<usize> = Vec::new();
        for (variant, case) in cases.iter().enumerate() {
            let all_no_room = fields
                .get(variant)
                .map(|fields| fields.iter().all(|field| takes_no_room(&field.info)))
                .unwrap_or(true);
            if !(!case.inhabited && all_no_room) {
                present.push(variant);
            }
        }
        if present.len() <= 1 {
            return Err(gate(
                RejectionReason::LayoutNotRepresentable,
                "a multi-variant type collapses to at most one present variant",
            ));
        }
        for &variant in &present {
            if !cases[variant].inhabited {
                return Err(gate(
                    RejectionReason::LayoutNotRepresentable,
                    "an enum variant has no values and no discriminant",
                ));
            }
        }
        let discriminants: Vec<i64> = present
            .iter()
            .map(|&index| {
                definition
                    .repr
                    .discriminants
                    .get(index)
                    .copied()
                    .unwrap_or(index as i64)
            })
            .collect();

        let tag_size = match definition.repr.tag {
            Some(tag) => {
                let tag_size = tag.width_bits() / 8;
                if !matches!(tag_size, 1 | 2 | 4 | 8) {
                    return Err(gate(
                        RejectionReason::LayoutNotRepresentable,
                        format!("declared enum tag width {tag_size} is unsupported"),
                    ));
                }
                for &discriminant in &discriminants {
                    if !fits_discriminant(discriminant, tag.width_bits(), Some(tag.is_signed())) {
                        return Err(gate(
                            RejectionReason::LayoutNotRepresentable,
                            format!("enum discriminant {discriminant} does not fit declared tag"),
                        ));
                    }
                }
                tag_size
            }
            None => {
                let narrowest = narrowest_tag(&discriminants);
                let mut room = 32u32;
                for &variant in &present {
                    let order = &cases[variant].order;
                    let mut first_align = 32u32;
                    for &field_number in order {
                        let field = &fields[variant][field_number];
                        if !takes_no_room(&field.info) {
                            first_align = field.info.align;
                            break;
                        }
                    }
                    room = room.min(first_align.max(1));
                }
                if room <= 16 && int_align(room) == room {
                    narrowest.max(room.min(8))
                } else {
                    narrowest
                }
            }
        };

        let front = front_plan(&cases, &fields, &present, tag_size)?;
        let niche = if definition.hides_niche || definition.repr.tag.is_some() {
            None
        } else {
            niche_plan(&cases, &fields, &present)
        };
        if let Some((niche_size, niche_align, niche_remaining)) = niche {
            let smaller = (niche_size, niche_align) < (front.size, front.align)
                || ((niche_size, niche_align) == (front.size, front.align)
                    && niche_remaining > front.remaining_niche.map(|n| n.values).unwrap_or(0));
            if smaller {
                return Err(gate(
                    RejectionReason::LayoutNotRepresentable,
                    "Rattle selects a niche-tagged enum plan, for which TYPES has no encoding",
                ));
            }
        }
        let size = front.size;
        let align = front.align;
        let offsets = front.offsets;
        if !matches!(align, 1 | 2 | 4 | 8) {
            return Err(gate(
                RejectionReason::LayoutNotRepresentable,
                format!("enum alignment {align} is unsupported"),
            ));
        }
        let mut variants: Vec<VariantLayout> = Vec::new();
        let mut seen_discriminants: BTreeSet<u64> = BTreeSet::new();
        for (position, &variant) in present.iter().enumerate() {
            let value = masked_discriminant(discriminants[position], tag_size);
            if !seen_discriminants.insert(value) {
                return Err(gate(
                    RejectionReason::LayoutNotRepresentable,
                    "enum discriminants collide in the selected tag width",
                ));
            }
            let layout_fields = fields[variant]
                .iter()
                .enumerate()
                .map(|(number, field)| FieldLayout {
                    offset: offsets[position][number],
                    ty: field.ty,
                })
                .collect();
            variants.push(VariantLayout {
                discriminant: value,
                fields: layout_fields,
            });
        }
        Ok((
            TypeLayout {
                kind: TypeKind::Enum,
                flags: 0,
                size,
                align,
                detail: TypeDetail::Enum(EnumLayout {
                    tag_offset: 0,
                    tag_size: tag_size as u8,
                    variants,
                }),
            },
            TypeInfo {
                size,
                align,
                niche: None,
                inhabited: true,
                depth,
            },
        ))
    }

    fn intern_const(&mut self, ty: u32, value: u64) -> Result<u32, LowerError> {
        if let Some(&index) = self.const_index.get(&(ty, value)) {
            return Ok(index);
        }
        if self.consts.len() >= self.limits.max_constants as usize {
            return Err(LowerError::limit(
                "constants",
                self.consts.len() as u64 + 1,
                self.limits.max_constants as u64,
            ));
        }
        let index = self.consts.len() as u32;
        self.consts.push(ConstEntry { ty, value });
        self.const_index.insert((ty, value), index);
        Ok(index)
    }

    fn constant_operand(
        &mut self,
        function: &Function,
        ty: Ty,
        bits: u64,
    ) -> Result<(u32, u32), LowerError> {
        let resolved = self.resolve_ty(ty, &function.generics, 0)?;
        let canonical = canonical_scalar(&resolved, bits as u128, false)?;
        let ty_index = self.intern_type(&resolved)?;
        let index = self.intern_const(ty_index, canonical)?;
        Ok((ty_index, index))
    }

    fn operand_ref(
        &mut self,
        function: &Function,
        operand: &Operand,
    ) -> Result<OperandRef, LowerError> {
        match operand {
            Operand::Copy(local) => Ok(OperandRef::local(*local)),
            Operand::Constant(ty, bits) => {
                let (_, index) = self.constant_operand(function, *ty, *bits)?;
                Ok(OperandRef::constant(index))
            }
            Operand::WideConstant(_, _) => Err(gate(
                RejectionReason::Int128,
                "wide constant has no v1 encoding",
            )),
        }
    }

    fn push_operand(
        &mut self,
        function: &Function,
        state: &mut FuncState,
        operand: &Operand,
    ) -> Result<(), LowerError> {
        let offset = state.code.len() as u32;
        match operand {
            Operand::Copy(local) => {
                ins_get_local(&mut state.code, *local);
                record(state, offset, 0, 1, 0, InsFlow::Fallthrough);
                Ok(())
            }
            Operand::Constant(ty, bits) => {
                let (_, index) = self.constant_operand(function, *ty, *bits)?;
                ins_push_const(&mut state.code, index);
                record(state, offset, 0, 1, 0, InsFlow::Fallthrough);
                Ok(())
            }
            Operand::WideConstant(_, _) => Err(gate(
                RejectionReason::Int128,
                "wide constant operand has no v1 encoding",
            )),
        }
    }

    fn push_u32_zero(&mut self, state: &mut FuncState) -> Result<(), LowerError> {
        let offset = state.code.len() as u32;
        let ty = Rty::Int {
            bits: 32,
            signed: false,
        };
        let ty_index = self.intern_type(&ty)?;
        let index = self.intern_const(ty_index, 0)?;
        ins_push_const(&mut state.code, index);
        record(state, offset, 0, 1, 0, InsFlow::Fallthrough);
        Ok(())
    }

    fn place_encoding(
        &mut self,
        function: &Function,
        place: &Place,
    ) -> Result<PlaceEnc, LowerError> {
        let ptr = self.operand_ref(function, &place.pointer)?;
        let resolved = self.resolve_ty(place.ty, &function.generics, 0)?;
        let ty = self.intern_type(&resolved)?;
        let mut projections: Vec<PlaceProjection> = Vec::new();
        for projection in &place.projections {
            let encoded = match projection {
                Projection::Field(variant, field) => PlaceProjection::Field {
                    variant: *variant,
                    field: *field,
                },
                Projection::Element(operand) => {
                    PlaceProjection::Element(self.operand_ref(function, operand)?)
                }
                Projection::Further(operand) => {
                    PlaceProjection::Further(self.operand_ref(function, operand)?)
                }
                Projection::Unaligned => PlaceProjection::Unaligned,
            };
            projections.push(encoded);
        }
        Ok(PlaceEnc {
            ptr,
            ty,
            projections,
        })
    }

    fn final_place_type(&mut self, function: &Function, place: &Place) -> Result<u32, LowerError> {
        let resolved = self.resolve_ty(place.ty, &function.generics, 0)?;
        let mut current = self.intern_type(&resolved)?;
        for projection in &place.projections {
            match projection {
                Projection::Field(variant, field) => {
                    let layout = self
                        .types
                        .get(current as usize)
                        .cloned()
                        .ok_or_else(|| malformed("place field projection on invalid type"))?;
                    let fields = match layout.detail {
                        TypeDetail::Record(fields) => {
                            if *variant != 0 {
                                return Err(malformed(
                                    "field projection on a Record must use variant 0",
                                ));
                            }
                            fields
                        }
                        TypeDetail::Enum(enum_layout) => enum_layout
                            .variants
                            .get(*variant as usize)
                            .ok_or_else(|| malformed("field projection variant out of range"))?
                            .fields
                            .clone(),
                        _ => {
                            return Err(malformed(
                                "field projection applies to a non-record/enum type",
                            ))
                        }
                    };
                    current = fields
                        .get(*field as usize)
                        .map(|field| field.ty)
                        .ok_or_else(|| malformed("field projection index out of range"))?;
                }
                Projection::Element(_) => {
                    let layout = self
                        .types
                        .get(current as usize)
                        .cloned()
                        .ok_or_else(|| malformed("element projection on invalid type"))?;
                    current = match layout.detail {
                        TypeDetail::Array(array) => array.elem_ty,
                        _ => return Err(malformed("element projection applies to a non-array")),
                    };
                }
                Projection::Further(_) | Projection::Unaligned => {}
            }
        }
        Ok(current)
    }

    fn local_rty<'b>(&self, state: &'b FuncState, local: u32) -> Result<&'b Rty, LowerError> {
        state
            .local_types
            .get(local as usize)
            .ok_or_else(|| malformed(format!("local {local} out of range")))
    }

    fn local_ty_index(&self, state: &FuncState, local: u32) -> Result<u32, LowerError> {
        state
            .local_type_indices
            .get(local as usize)
            .copied()
            .ok_or_else(|| malformed(format!("local {local} out of range")))
    }

    fn emit_statement(
        &mut self,
        function: &'a Function,
        state: &mut FuncState,
        statement: &'a Statement,
    ) -> Result<bool, LowerError> {
        match statement {
            Statement::Assign(local, rvalue) => {
                if let Rvalue::ConstValue(term) = rvalue {
                    let value = function.generics.constant_of(*term).ok_or_else(|| {
                        gate(
                            RejectionReason::GenericNotEliminated,
                            format!("ConstValue({term}) does not resolve to Term::Const"),
                        )
                    })?;
                    let local_ty = self.local_rty(state, *local)?.clone();
                    let ty_index = self.local_ty_index(state, *local)?;
                    let canonical = canonical_scalar(&local_ty, value as u128, true)?;
                    let index = self.intern_const(ty_index, canonical)?;
                    let offset = state.code.len() as u32;
                    ins_push_const(&mut state.code, index);
                    record(state, offset, 0, 1, 0, InsFlow::Fallthrough);
                } else {
                    self.emit_rvalue(function, state, rvalue)?;
                }
                let offset = state.code.len() as u32;
                ins_set_local(&mut state.code, *local);
                record(state, offset, 1, 0, 0, InsFlow::Fallthrough);
                Ok(true)
            }
            Statement::Store(place, operand) => {
                self.push_operand(function, state, operand)?;
                let encoded = self.place_encoding(function, place)?;
                let offset = state.code.len() as u32;
                ins_store(&mut state.code, &encoded);
                record(state, offset, 1, 0, 0, InsFlow::Fallthrough);
                Ok(true)
            }
            Statement::Call(destination, callee, arguments) => {
                self.emit_call_statement(function, state, *destination, callee, arguments)
            }
            Statement::WithStorage(local, ty, body) => {
                let local_index = self.local_ty_index(state, *local)?;
                let local_kind = self
                    .types
                    .get(local_index as usize)
                    .map(|layout| layout.kind)
                    .ok_or_else(|| malformed("WithStorage local type out of range"))?;
                if local_kind != TypeKind::Ref {
                    return Err(malformed(
                        "WithStorage local must be a Ref slot for ALLOC_STORAGE",
                    ));
                }
                let resolved = self.resolve_ty(*ty, &function.generics, 0)?;
                let ty_index = self.intern_type(&resolved)?;
                let offset = state.code.len() as u32;
                ins_alloc_storage(&mut state.code, ty_index, *local);
                record(state, offset, 0, 0, 1, InsFlow::Fallthrough);
                state.scopes.push(Scope::WithStorage);
                let depth = state
                    .scopes
                    .iter()
                    .filter(|scope| matches!(scope, Scope::WithStorage))
                    .count() as u32;
                state.max_storage_depth = state.max_storage_depth.max(depth);
                let falls = self.emit_body(function, state, body)?;
                let _ = state.scopes.pop();
                if falls {
                    emit_free_storage(state);
                }
                Ok(falls)
            }
            Statement::Cond(test, then_body, else_body) => {
                self.push_operand(function, state, test)?;
                let else_label = next_label(state);
                let end_label = next_label(state);
                emit_branch(state, Opcode::JumpIfZero, else_label);
                let then_falls = self.emit_body(function, state, then_body)?;
                if then_falls {
                    emit_jump(state, end_label);
                }
                bind_label(state, else_label);
                let else_falls = self.emit_body(function, state, else_body)?;
                bind_label(state, end_label);
                Ok(then_falls || else_falls)
            }
            Statement::Switch(test, arms, otherwise) => {
                self.emit_switch_statement(function, state, test, arms, otherwise)
            }
            Statement::Block(body) => {
                let label = next_label(state);
                state.scopes.push(Scope::Block {
                    label,
                    reached: false,
                });
                let inner_falls = self.emit_body(function, state, body)?;
                let popped = state.scopes.pop();
                bind_label(state, label);
                let reached = matches!(popped, Some(Scope::Block { reached: true, .. }));
                Ok(inner_falls || reached)
            }
            Statement::Loop(body) => {
                let header = next_label(state);
                bind_label(state, header);
                state.scopes.push(Scope::Loop { label: header });
                let inner_falls = self.emit_body(function, state, body)?;
                let _ = state.scopes.pop();
                if inner_falls {
                    emit_jump(state, header);
                }
                Ok(false)
            }
            Statement::Exit(depth) => {
                let mut remaining = *depth as usize;
                let mut target: Option<(usize, u32)> = None;
                for (index, scope) in state.scopes.iter().enumerate().rev() {
                    match scope {
                        Scope::Block { label, .. } | Scope::Loop { label } => {
                            if remaining == 0 {
                                target = Some((index, *label));
                                break;
                            }
                            remaining -= 1;
                        }
                        Scope::WithStorage => {}
                    }
                }
                let (target_index, target_label) = target.ok_or_else(|| {
                    malformed(format!("Exit({depth}) names no enclosing Block/Loop scope"))
                })?;
                for index in ((target_index + 1)..state.scopes.len()).rev() {
                    if matches!(state.scopes.get(index), Some(Scope::WithStorage)) {
                        emit_free_storage(state);
                    }
                }
                if let Some(Scope::Block { reached, .. }) = state.scopes.get_mut(target_index) {
                    *reached = true;
                }
                emit_branch(state, Opcode::Exit, target_label);
                Ok(false)
            }
            Statement::Return(operand) => {
                self.push_operand(function, state, operand)?;
                for index in (0..state.scopes.len()).rev() {
                    if matches!(state.scopes.get(index), Some(Scope::WithStorage)) {
                        emit_free_storage(state);
                    }
                }
                let offset = state.code.len() as u32;
                ins_return(&mut state.code);
                record(state, offset, 1, 0, 0, InsFlow::Terminate);
                Ok(false)
            }
            Statement::Label(_) => Ok(true),
            Statement::Abort(kind) => {
                let offset = state.code.len() as u32;
                ins_abort(&mut state.code, kind.vm_abort_kind());
                record(state, offset, 0, 0, 0, InsFlow::Terminate);
                Ok(false)
            }
            Statement::Unreachable => {
                let offset = state.code.len() as u32;
                ins_unreachable(&mut state.code);
                record(state, offset, 0, 0, 0, InsFlow::Terminate);
                Ok(false)
            }
            other => {
                let reason = match MirKind::Statement(other.kind()).accepts_v1() {
                    Ok(()) => RejectionReason::NotInAllowlist,
                    Err(reason) => reason,
                };
                Err(gate(
                    reason,
                    format!("statement {:?} has no v1 lowering", other.kind()),
                ))
            }
        }
    }

    fn emit_call_statement(
        &mut self,
        function: &'a Function,
        state: &mut FuncState,
        destination: u32,
        callee: &'a FunctionRef,
        arguments: &'a [Operand],
    ) -> Result<bool, LowerError> {
        let FunctionRef::Function(id, generic_arguments) = callee else {
            let reason = match MirKind::FunctionRef(callee.kind()).accepts_v1() {
                Ok(()) => RejectionReason::IndirectCall,
                Err(reason) => reason,
            };
            return Err(gate(reason, "non-direct call has no v1 encoding"));
        };
        for argument in generic_arguments {
            let index = match argument {
                crate::mir::GenericArg::Known(index) => *index,
                _ => {
                    return Err(gate(
                        RejectionReason::TableGenericArg,
                        "callee generic argument is not Known",
                    ))
                }
            };
            let _ = self.resolve_term_key(index, &function.generics, 0)?;
        }
        let fn_index =
            self.fn_index.get(id).copied().ok_or_else(|| {
                malformed(format!("call names unreachable function item id {id}"))
            })?;
        let callee_function = self
            .functions_order
            .get(fn_index as usize)
            .copied()
            .ok_or_else(|| malformed("function table index out of range"))?;
        if arguments.len() != callee_function.parameters.len() {
            return Err(malformed(format!(
                "call to {} has {} arguments, expected {}",
                callee_function.name,
                arguments.len(),
                callee_function.parameters.len()
            )));
        }
        for argument in arguments {
            self.push_operand(function, state, argument)?;
        }
        let returned = self.resolve_ty(callee_function.result, &callee_function.generics, 0)?;
        let return_index = self.intern_type(&returned)?;
        let return_layout = self
            .types
            .get(return_index as usize)
            .cloned()
            .ok_or_else(|| malformed("callee return type missing"))?;
        if is_aggregate_kind(return_layout.kind) {
            note_temp(state, return_layout.size, &self.limits)?;
        }
        let offset = state.code.len() as u32;
        ins_call(&mut state.code, fn_index);
        record(
            state,
            offset,
            callee_function.parameters.len() as u32,
            1,
            0,
            InsFlow::Fallthrough,
        );
        let offset = state.code.len() as u32;
        ins_set_local(&mut state.code, destination);
        record(state, offset, 1, 0, 0, InsFlow::Fallthrough);
        Ok(true)
    }

    fn emit_switch_statement(
        &mut self,
        function: &'a Function,
        state: &mut FuncState,
        test: &'a Operand,
        arms: &'a [crate::mir::Arm],
        otherwise: &'a Body,
    ) -> Result<bool, LowerError> {
        let test_ty = self.operand_rty(function, state, test)?;
        let mut arm_labels: Vec<u32> = Vec::new();
        let mut lowered_arms: Vec<SwitchArm> = Vec::new();
        for arm in arms {
            let target = next_label(state);
            let mut keys: Vec<u64> = Vec::new();
            for &key in &arm.keys {
                let key = canonical_switch_key_for(&key, &test_ty)
                    .ok_or_else(|| LowerError::limit("switch_key_bits", 128, 64))?;
                keys.push(key);
            }
            arm_labels.push(target);
            lowered_arms.push(SwitchArm { keys, target });
        }
        let otherwise_label = next_label(state);
        let end_label = next_label(state);
        self.push_operand(function, state, test)?;
        let offset = state.code.len() as u32;
        let entries = switch_entries(&lowered_arms);
        if entries.len() > MAX_SWITCH_ENTRIES_V1 as usize {
            return Err(LowerError::limit(
                "switch_entries",
                entries.len() as u64,
                MAX_SWITCH_ENTRIES_V1 as u64,
            ));
        }
        let total = state.switch_keys_total as u64 + entries.len() as u64;
        if total > MAX_SWITCH_TOTAL_KEYS_V1 as u64 {
            return Err(LowerError::limit(
                "switch_keys",
                total,
                MAX_SWITCH_TOTAL_KEYS_V1 as u64,
            ));
        }
        state.switch_keys_total = total as u32;
        ins_op(&mut state.code, Opcode::Switch);
        write_u16_le(&mut state.code, entries.len() as u16);
        let mut flow_targets: Vec<u32> = Vec::new();
        for (key, label) in entries {
            write_u64_le(&mut state.code, key);
            let operand_offset = state.code.len();
            write_u32_le(&mut state.code, 0);
            state.fixups.push(Fixup {
                operand_offset,
                label,
            });
            flow_targets.push(label);
        }
        write_u32_le(&mut state.code, 0);
        let operand_offset = state.code.len() - 4;
        state.fixups.push(Fixup {
            operand_offset,
            label: otherwise_label,
        });
        flow_targets.push(otherwise_label);
        record(state, offset, 1, 0, 0, InsFlow::Switch(flow_targets));

        let mut any_arm_falls = false;
        for (arm_index, arm) in arms.iter().enumerate() {
            let label = arm_labels[arm_index];
            bind_label(state, label);
            let falls = self.emit_body(function, state, &arm.body)?;
            if falls {
                emit_jump(state, end_label);
                any_arm_falls = true;
            }
        }
        bind_label(state, otherwise_label);
        let otherwise_falls = self.emit_body(function, state, otherwise)?;
        bind_label(state, end_label);
        Ok(any_arm_falls || otherwise_falls)
    }

    fn operand_rty(
        &self,
        function: &Function,
        state: &FuncState,
        operand: &Operand,
    ) -> Result<Rty, LowerError> {
        match operand {
            Operand::Copy(local) => Ok(self.local_rty(state, *local)?.clone()),
            Operand::Constant(ty, _) => self.resolve_ty(*ty, &function.generics, 0),
            Operand::WideConstant(_, _) => Err(gate(
                RejectionReason::Int128,
                "switch scrutinee WideConstant",
            )),
        }
    }

    fn emit_body(
        &mut self,
        function: &'a Function,
        state: &mut FuncState,
        body: &'a Body,
    ) -> Result<bool, LowerError> {
        for statement in body {
            if !self.emit_statement(function, state, statement)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn emit_aggregate_rvalue(
        &mut self,
        function: &'a Function,
        state: &mut FuncState,
        rvalue: &'a Rvalue,
    ) -> Result<(), LowerError> {
        match rvalue {
            Rvalue::Cast(from, to, operand)
            | Rvalue::TruncatingCast(from, to, operand)
            | Rvalue::SaturatingCast(from, to, operand)
            | Rvalue::BitCast(from, to, operand) => {
                let from_ty = self.resolve_ty(*from, &function.generics, 0)?;
                let to_ty = self.resolve_ty(*to, &function.generics, 0)?;
                let from_index = self.intern_type(&from_ty)?;
                let to_index = self.intern_type(&to_ty)?;
                let opcode = match rvalue {
                    Rvalue::Cast(_, _, _) => Opcode::Cast,
                    Rvalue::TruncatingCast(_, _, _) => Opcode::TruncatingCast,
                    Rvalue::SaturatingCast(_, _, _) => Opcode::SaturatingCast,
                    _ => Opcode::BitCast,
                };
                let opcode = if is_ref_like(&from_ty) && is_ref_like(&to_ty) {
                    Opcode::BitCast
                } else {
                    opcode
                };
                self.push_operand(function, state, operand)?;
                let offset = state.code.len() as u32;
                ins_op_u32_u32(&mut state.code, opcode, from_index, to_index);
                record(state, offset, 1, 1, 0, InsFlow::Fallthrough);
                Ok(())
            }
            Rvalue::Construct(ty, variant, fields) => {
                let resolved = self.resolve_ty(*ty, &function.generics, 0)?;
                let ty_index = self.intern_type(&resolved)?;
                let layout = self
                    .types
                    .get(ty_index as usize)
                    .cloned()
                    .ok_or_else(|| malformed("CONSTRUCT type not interned"))?;
                let expected_fields = match &layout.detail {
                    TypeDetail::Record(fields) => {
                        if *variant != 0 {
                            return Err(malformed("Record CONSTRUCT requires variant 0"));
                        }
                        fields.len()
                    }
                    TypeDetail::Enum(enum_layout) => enum_layout
                        .variants
                        .get(*variant as usize)
                        .map(|variant| variant.fields.len())
                        .ok_or_else(|| malformed("CONSTRUCT variant out of range"))?,
                    _ => return Err(malformed("CONSTRUCT type is not Record/Enum")),
                };
                if fields.len() != expected_fields {
                    return Err(malformed(format!(
                        "CONSTRUCT has {} operands, TYPES names {expected_fields} fields",
                        fields.len()
                    )));
                }
                for field in fields {
                    self.push_operand(function, state, field)?;
                }
                note_temp(state, layout.size, &self.limits)?;
                let offset = state.code.len() as u32;
                ins_construct(&mut state.code, ty_index, *variant);
                record(
                    state,
                    offset,
                    fields.len() as u32,
                    1,
                    0,
                    InsFlow::Fallthrough,
                );
                Ok(())
            }
            Rvalue::Extract(operand, variant, field) => {
                let Operand::Copy(local) = operand else {
                    return Err(gate(
                        RejectionReason::UnsupportedType,
                        "EXTRACT operand must be a local copy",
                    ));
                };
                let ty_index = self.local_ty_index(state, *local)?;
                let layout = self
                    .types
                    .get(ty_index as usize)
                    .cloned()
                    .ok_or_else(|| malformed("EXTRACT type not interned"))?;
                let field_index = match &layout.detail {
                    TypeDetail::Record(fields) => {
                        if *variant != 0 {
                            return Err(malformed("Record EXTRACT requires variant 0"));
                        }
                        fields.get(*field as usize).map(|field| field.ty)
                    }
                    TypeDetail::Enum(enum_layout) => enum_layout
                        .variants
                        .get(*variant as usize)
                        .and_then(|variant| variant.fields.get(*field as usize))
                        .map(|field| field.ty),
                    _ => return Err(malformed("EXTRACT type is not Record/Enum")),
                }
                .ok_or_else(|| malformed("EXTRACT field out of range"))?;
                let field_layout = self
                    .types
                    .get(field_index as usize)
                    .cloned()
                    .ok_or_else(|| malformed("EXTRACT field type not interned"))?;
                if is_aggregate_kind(field_layout.kind) {
                    note_temp(state, field_layout.size, &self.limits)?;
                }
                self.push_operand(function, state, operand)?;
                let offset = state.code.len() as u32;
                ins_extract(&mut state.code, ty_index, *variant, *field);
                record(state, offset, 1, 1, 0, InsFlow::Fallthrough);
                Ok(())
            }
            Rvalue::VariantOf(operand) => {
                let Operand::Copy(local) = operand else {
                    return Err(gate(
                        RejectionReason::UnsupportedType,
                        "VARIANT_OF operand must be a local copy",
                    ));
                };
                let ty_index = self.local_ty_index(state, *local)?;
                let kind = self
                    .types
                    .get(ty_index as usize)
                    .map(|layout| layout.kind)
                    .ok_or_else(|| malformed("VARIANT_OF type not interned"))?;
                match kind {
                    TypeKind::Record => self.push_u32_zero(state),
                    TypeKind::Enum => {
                        self.push_operand(function, state, operand)?;
                        let offset = state.code.len() as u32;
                        ins_variant_of(&mut state.code, ty_index);
                        record(state, offset, 1, 1, 0, InsFlow::Fallthrough);
                        Ok(())
                    }
                    other => Err(malformed(format!(
                        "VARIANT_OF requires Record/Enum local, got {other:?}"
                    ))),
                }
            }
            Rvalue::Load(place) => {
                let encoded = self.place_encoding(function, place)?;
                let final_ty = self.final_place_type(function, place)?;
                let layout = self
                    .types
                    .get(final_ty as usize)
                    .cloned()
                    .ok_or_else(|| malformed("LOAD final type not interned"))?;
                if is_aggregate_kind(layout.kind) {
                    note_temp(state, layout.size, &self.limits)?;
                }
                let offset = state.code.len() as u32;
                ins_load(&mut state.code, &encoded);
                record(state, offset, 0, 1, 0, InsFlow::Fallthrough);
                Ok(())
            }
            Rvalue::AddressOf(place) => {
                let encoded = self.place_encoding(function, place)?;
                let offset = state.code.len() as u32;
                ins_address_of(&mut state.code, &encoded);
                record(state, offset, 0, 1, 0, InsFlow::Fallthrough);
                Ok(())
            }
            Rvalue::VariantAt(place) => {
                let final_ty = self.final_place_type(function, place)?;
                let kind = self
                    .types
                    .get(final_ty as usize)
                    .map(|layout| layout.kind)
                    .ok_or_else(|| malformed("VARIANT_AT final type not interned"))?;
                let encoded = self.place_encoding(function, place)?;
                match kind {
                    TypeKind::Enum => {
                        let offset = state.code.len() as u32;
                        ins_variant_at(&mut state.code, &encoded);
                        record(state, offset, 0, 1, 0, InsFlow::Fallthrough);
                        Ok(())
                    }
                    TypeKind::Record => {
                        let offset = state.code.len() as u32;
                        ins_address_of(&mut state.code, &encoded);
                        record(state, offset, 0, 1, 0, InsFlow::Fallthrough);
                        let offset = state.code.len() as u32;
                        ins_op(&mut state.code, Opcode::Pop);
                        record(state, offset, 1, 0, 0, InsFlow::Fallthrough);
                        self.push_u32_zero(state)
                    }
                    other => Err(malformed(format!(
                        "VARIANT_AT requires Record/Enum place, got {other:?}"
                    ))),
                }
            }
            Rvalue::SizeOf(ty) | Rvalue::AlignOf(ty) => {
                let resolved = self.resolve_ty(*ty, &function.generics, 0)?;
                let ty_index = self.intern_type(&resolved)?;
                let offset = state.code.len() as u32;
                if matches!(rvalue, Rvalue::SizeOf(_)) {
                    ins_size_of(&mut state.code, ty_index);
                } else {
                    ins_align_of(&mut state.code, ty_index);
                }
                record(state, offset, 0, 1, 0, InsFlow::Fallthrough);
                Ok(())
            }
            Rvalue::ConstValue(_) => Err(malformed(
                "ConstValue is only accepted as the whole RHS of Assign(local, ...)",
            )),
            Rvalue::StaticPointer(id) => {
                let index =
                    self.static_index.get(id).copied().ok_or_else(|| {
                        malformed(format!("StaticPointer names unknown static {id}"))
                    })?;
                let offset = state.code.len() as u32;
                ins_push_static(&mut state.code, index);
                record(state, offset, 0, 1, 0, InsFlow::Fallthrough);
                Ok(())
            }
            _ => Err(malformed("expected an aggregate or place rvalue")),
        }
    }

    fn emit_rvalue(
        &mut self,
        function: &'a Function,
        state: &mut FuncState,
        rvalue: &'a Rvalue,
    ) -> Result<(), LowerError> {
        match rvalue {
            Rvalue::Operand(operand) => self.push_operand(function, state, operand),
            Rvalue::Unary(op, ty, operand) => {
                let resolved = self.resolve_ty(*ty, &function.generics, 0)?;
                let arith_ty = arith_type(&resolved).ok_or_else(|| {
                    gate(
                        RejectionReason::OperatorOnUnsupportedTy,
                        format!("unary operator on {resolved:?}"),
                    )
                })?;
                let mode = op
                    .mode()
                    .unwrap_or(Mode::Strict)
                    .arith_mode()
                    .ok_or_else(|| {
                        gate(
                            RejectionReason::OperatorModeNotAllowed,
                            "unary operator mode AnyNan has no bytecode encoding",
                        )
                    })?;
                let opcode = opcode_for_unary(op)?;
                self.push_operand(function, state, operand)?;
                let offset = state.code.len() as u32;
                ins_ty_mode(&mut state.code, opcode, arith_ty, mode);
                record(state, offset, 1, 1, 0, InsFlow::Fallthrough);
                Ok(())
            }
            Rvalue::Binary(op, ty, left, right) => {
                let resolved = self.resolve_ty(*ty, &function.generics, 0)?;
                let ref_equality = matches!(resolved, Rty::RawPointer | Rty::NonNull)
                    && matches!(op, crate::mir::BinaryOp::Eq | crate::mir::BinaryOp::Ne);
                let arith_ty = if ref_equality {
                    None
                } else {
                    Some(arith_type(&resolved).ok_or_else(|| {
                        gate(
                            RejectionReason::OperatorOnUnsupportedTy,
                            format!("binary operator on {resolved:?}"),
                        )
                    })?)
                };
                let mode = if ref_equality {
                    ArithMode::Strict
                } else {
                    op.mode().arith_mode().ok_or_else(|| {
                        gate(
                            RejectionReason::OperatorModeNotAllowed,
                            "binary operator mode AnyNan has no bytecode encoding",
                        )
                    })?
                };
                let opcode = opcode_for_binary(op, ref_equality)?;
                self.push_operand(function, state, left)?;
                self.push_operand(function, state, right)?;
                let offset = state.code.len() as u32;
                if let Some(arith_ty) = arith_ty {
                    ins_ty_mode(&mut state.code, opcode, arith_ty, mode);
                } else {
                    ins_op(&mut state.code, opcode);
                }
                record(state, offset, 2, 1, 0, InsFlow::Fallthrough);
                Ok(())
            }
            Rvalue::Cast(_, _, _)
            | Rvalue::TruncatingCast(_, _, _)
            | Rvalue::SaturatingCast(_, _, _)
            | Rvalue::BitCast(_, _, _)
            | Rvalue::Construct(_, _, _)
            | Rvalue::Extract(_, _, _)
            | Rvalue::VariantOf(_)
            | Rvalue::Load(_)
            | Rvalue::AddressOf(_)
            | Rvalue::VariantAt(_)
            | Rvalue::SizeOf(_)
            | Rvalue::AlignOf(_)
            | Rvalue::ConstValue(_)
            | Rvalue::StaticPointer(_) => self.emit_aggregate_rvalue(function, state, rvalue),
            Rvalue::Intrinsic(intrinsic, operands) => {
                let name = intrinsic.system_call_name().ok_or_else(|| {
                    gate(
                        RejectionReason::UnlistedIntrinsic,
                        "only SystemCall intrinsics have a v1 lowering",
                    )
                })?;
                let binding = host_syscall_binding(name).ok_or_else(|| {
                    gate(
                        RejectionReason::SystemCallIntrinsic,
                        "system call name is not on the host ABI allowlist",
                    )
                })?;
                if operands.len() != binding.mir_arity {
                    return Err(malformed(format!(
                        "system call {} expects {} operands, found {}",
                        binding.name,
                        binding.mir_arity,
                        operands.len()
                    )));
                }
                if name == b"report" {
                    self.push_u32_zero(state)?;
                    self.push_u32_zero(state)?;
                }
                for operand in operands {
                    self.push_operand(function, state, operand)?;
                }
                let offset = state.code.len() as u32;
                ins_syscall(&mut state.code, binding.syscall.id() as u16);
                record(
                    state,
                    offset,
                    binding.syscall.arity(),
                    binding.syscall.result_count(),
                    0,
                    InsFlow::Fallthrough,
                );
                Ok(())
            }
            other => {
                let reason = match MirKind::Rvalue(other.kind()).accepts_v1() {
                    Ok(()) => RejectionReason::NotInAllowlist,
                    Err(reason) => reason,
                };
                Err(gate(
                    reason,
                    format!("rvalue {:?} has no v1 lowering", other.kind()),
                ))
            }
        }
    }

    fn emit_function(
        &mut self,
        function: &'a Function,
    ) -> Result<(FunctionMeta, Vec<u8>), LowerError> {
        let local_count = function.local_count() as usize;
        if local_count > MAX_LOCALS_V1 as usize {
            return Err(LowerError::limit(
                "locals_per_function",
                local_count as u64,
                MAX_LOCALS_V1 as u64,
            ));
        }
        if function.parameters.len() as u64 > MAX_PARAMS_PER_FUNCTION_V1 as u64 {
            return Err(LowerError::limit(
                "parameters",
                function.parameters.len() as u64,
                MAX_PARAMS_PER_FUNCTION_V1 as u64,
            ));
        }
        let mut local_types: Vec<Rty> = Vec::with_capacity(local_count);
        let mut local_type_indices: Vec<u32> = Vec::with_capacity(local_count);
        for ty in function.parameters.iter().chain(function.variables.iter()) {
            let resolved = self.resolve_ty(*ty, &function.generics, 0)?;
            let index = self.intern_type(&resolved)?;
            local_types.push(resolved);
            local_type_indices.push(index);
        }
        let return_ty = self.resolve_ty(function.result, &function.generics, 0)?;
        let return_ty_index = self.intern_type(&return_ty)?;
        let mut state = FuncState::new(local_types, local_type_indices, return_ty.clone());
        let falls = self.emit_body(function, &mut state, &function.body)?;
        if falls {
            if !matches!(state.return_ty, Rty::Unit) {
                return Err(malformed(
                    "a non-Unit function may not fall through without Return",
                ));
            }
            let index = self.intern_const(return_ty_index, 0)?;
            let offset = state.code.len() as u32;
            ins_push_const(&mut state.code, index);
            record(&mut state, offset, 0, 1, 0, InsFlow::Fallthrough);
            let offset = state.code.len() as u32;
            ins_return(&mut state.code);
            record(&mut state, offset, 1, 0, 0, InsFlow::Terminate);
        }
        resolve_fixups(&mut state)?;
        let max_stack = compute_max_stack(&state)?;
        if max_stack > self.limits.max_stack_slots_per_frame {
            return Err(LowerError::limit(
                "max_stack",
                max_stack as u64,
                self.limits.max_stack_slots_per_frame as u64,
            ));
        }
        if state.max_storage_depth > self.limits.max_storage_depth_per_frame {
            return Err(LowerError::limit(
                "max_storage_depth",
                state.max_storage_depth as u64,
                self.limits.max_storage_depth_per_frame as u64,
            ));
        }
        let mut locals: Vec<LocalLayout> = Vec::new();
        let mut local_bytes: u64 = 0;
        for &ty_index in &state.local_type_indices {
            let layout = self
                .types
                .get(ty_index as usize)
                .cloned()
                .ok_or_else(|| malformed("local type not interned"))?;
            let span = if is_aggregate_kind(layout.kind) {
                align_up_u64(layout.size as u64, 8)?
            } else {
                8
            };
            if span > u32::MAX as u64 || local_bytes > u32::MAX as u64 {
                return Err(LowerError::limit(
                    "local_bytes",
                    local_bytes.saturating_add(span),
                    u32::MAX as u64,
                ));
            }
            locals.push(LocalLayout {
                offset: local_bytes as u32,
                size: span as u32,
                ty: ty_index,
            });
            local_bytes = local_bytes
                .checked_add(span)
                .ok_or_else(|| LowerError::limit("local_bytes", u64::MAX, u32::MAX as u64))?;
        }
        let frame_bytes = local_bytes
            .checked_add(state.temp_bytes as u64)
            .and_then(|value| value.checked_add((max_stack as u64).checked_mul(8)?))
            .ok_or_else(|| {
                LowerError::limit("stack_bytes", u64::MAX, self.limits.max_stack_bytes)
            })?;
        if frame_bytes > self.limits.max_stack_bytes {
            return Err(LowerError::limit(
                "stack_bytes",
                frame_bytes,
                self.limits.max_stack_bytes,
            ));
        }
        let code_len = u32::try_from(state.code.len())
            .map_err(|_| LowerError::limit("code_bytes", u64::MAX, u32::MAX as u64))?;
        let meta = FunctionMeta {
            code_offset: 0,
            code_len,
            param_count: function.parameters.len() as u32,
            local_count: function.local_count(),
            local_bytes: local_bytes as u32,
            temp_bytes: state.temp_bytes,
            max_stack,
            max_storage_depth: state.max_storage_depth,
            return_ty: return_ty_index,
            locals,
        };
        Ok((meta, state.code))
    }

    fn encode_static(&mut self, static_decl: &'a Static) -> Result<StaticEntry, LowerError> {
        let generics = Generics {
            parameter_count: 0,
            terms: static_decl.terms.clone(),
        };
        let resolved = self.resolve_ty(static_decl.ty, &generics, 0)?;
        let ty_index = self.intern_type(&resolved)?;
        let layout = self
            .types
            .get(ty_index as usize)
            .cloned()
            .ok_or_else(|| malformed("static type not interned"))?;
        if layout.size as u64 > self.limits.max_bytecode_bytes {
            return Err(LowerError::limit(
                "static_bytes",
                layout.size as u64,
                self.limits.max_bytecode_bytes,
            ));
        }
        let bytes = self.encode_constant_bytes(&static_decl.initial, &generics, ty_index, 0)?;
        Ok(StaticEntry {
            align: layout.align,
            offset: 0,
            size: layout.size,
            bytes,
        })
    }

    fn encode_constant_bytes(
        &mut self,
        constant: &Constant,
        generics: &Generics,
        expected_ty: u32,
        depth: u32,
    ) -> Result<Vec<u8>, LowerError> {
        if depth > CONSTANT_DEPTH {
            return Err(LowerError::limit(
                "constant_depth",
                depth as u64,
                CONSTANT_DEPTH as u64,
            ));
        }
        let expected_layout = self
            .types
            .get(expected_ty as usize)
            .cloned()
            .ok_or_else(|| malformed("constant expected type not interned"))?;
        if expected_layout.size as u64 > self.limits.max_bytecode_bytes {
            return Err(LowerError::limit(
                "static_bytes",
                expected_layout.size as u64,
                self.limits.max_bytecode_bytes,
            ));
        }
        match constant {
            Constant::Scalar(ty, bits) => {
                let resolved = self.resolve_ty(*ty, generics, 0)?;
                let canonical = canonical_scalar(&resolved, *bits, false)?;
                let scalar_size = scalar_size(&resolved).ok_or_else(|| {
                    gate(
                        RejectionReason::InvalidConstant,
                        "static scalar has an aggregate type",
                    )
                })?;
                if scalar_size != expected_layout.size {
                    return Err(malformed(format!(
                        "static scalar constant type {resolved:?} ({scalar_size} bytes) does not match expected {}-byte type",
                        expected_layout.size
                    )));
                }
                let mut bytes = vec![0u8; expected_layout.size as usize];
                let encoded = canonical.to_le_bytes();
                let count = (expected_layout.size as usize).min(encoded.len());
                bytes[..count].copy_from_slice(&encoded[..count]);
                Ok(bytes)
            }
            Constant::Aggregate(ty, variant, fields) => {
                let resolved = self.resolve_ty(*ty, generics, 0)?;
                let ty_index = self.intern_type(&resolved)?;
                if ty_index != expected_ty {
                    return Err(malformed(format!(
                        "aggregate initializer type {ty:?} does not match the static/field type"
                    )));
                }
                let mut bytes = vec![0u8; expected_layout.size as usize];
                let field_layouts = match &expected_layout.detail {
                    TypeDetail::Record(fields_layout) => {
                        if *variant != 0 {
                            return Err(malformed("record static initializer requires variant 0"));
                        }
                        fields_layout.clone()
                    }
                    TypeDetail::Enum(enum_layout) => {
                        let variant_layout = enum_layout
                            .variants
                            .get(*variant as usize)
                            .ok_or_else(|| malformed("enum initializer variant out of range"))?
                            .clone();
                        let tag_offset = enum_layout.tag_offset as usize;
                        let tag_size = enum_layout.tag_size as usize;
                        let tag_bytes = variant_layout.discriminant.to_le_bytes();
                        let end = tag_offset
                            .checked_add(tag_size)
                            .ok_or_else(|| malformed("enum tag range overflow"))?;
                        if end > bytes.len() {
                            return Err(malformed("enum tag is outside the static bytes"));
                        }
                        bytes[tag_offset..end].copy_from_slice(&tag_bytes[..tag_size]);
                        variant_layout.fields
                    }
                    _ => return Err(malformed("aggregate initializer has a non-aggregate type")),
                };
                if fields.len() != field_layouts.len() {
                    return Err(malformed(format!(
                        "aggregate initializer has {} fields, layout requires {}",
                        fields.len(),
                        field_layouts.len()
                    )));
                }
                for (field, field_layout) in fields.iter().zip(field_layouts.iter()) {
                    let field_bytes =
                        self.encode_constant_bytes(field, generics, field_layout.ty, depth + 1)?;
                    let offset = field_layout.offset as usize;
                    let end = offset.checked_add(field_bytes.len()).ok_or_else(|| {
                        LowerError::limit("static_bytes", u64::MAX, self.limits.max_bytecode_bytes)
                    })?;
                    if end > bytes.len() {
                        return Err(malformed("aggregate field is outside the static bytes"));
                    }
                    bytes[offset..end].copy_from_slice(&field_bytes);
                }
                Ok(bytes)
            }
            Constant::Repeat(ty, count, element) => {
                let (elem_ty, expected_count, elem_stride) = match expected_layout.detail {
                    TypeDetail::Array(array) => (array.elem_ty, array.count, array.elem_stride),
                    _ => return Err(malformed("Repeat initializer requires an Array type")),
                };
                let resolved_element = self.resolve_ty(*ty, generics, 0)?;
                let element_index = self.intern_type(&resolved_element)?;
                if element_index != elem_ty || *count != expected_count as u64 {
                    return Err(malformed(
                        "Repeat initializer element type/count does not match the array layout",
                    ));
                }
                let element_bytes =
                    self.encode_constant_bytes(element, generics, elem_ty, depth + 1)?;
                if element_bytes.len() as u64 != elem_stride as u64 {
                    return Err(malformed(format!(
                        "Repeat element has {} bytes, array stride is {elem_stride}",
                        element_bytes.len()
                    )));
                }
                let total = (element_bytes.len() as u64)
                    .checked_mul(*count)
                    .ok_or_else(|| {
                        LowerError::limit("static_bytes", u64::MAX, self.limits.max_bytecode_bytes)
                    })?;
                if total > self.limits.max_bytecode_bytes || total != expected_layout.size as u64 {
                    return Err(LowerError::limit(
                        "static_bytes",
                        total,
                        self.limits.max_bytecode_bytes,
                    ));
                }
                let mut bytes = vec![0u8; expected_layout.size as usize];
                for index in 0..*count as usize {
                    let offset = index * elem_stride as usize;
                    let end = offset + elem_stride as usize;
                    if end > bytes.len() {
                        return Err(malformed("Repeat element is outside the static bytes"));
                    }
                    bytes[offset..end].copy_from_slice(&element_bytes);
                }
                Ok(bytes)
            }
            Constant::Function(_, _) => Err(gate(
                RejectionReason::FunctionPointer,
                "function pointer in a static initializer",
            )),
            Constant::Table(_) => Err(gate(
                RejectionReason::TablePointer,
                "table pointer in a static initializer",
            )),
            Constant::Static(_, _) => Err(gate(
                RejectionReason::RelocatableStatic,
                "pointer to another static in a static initializer",
            )),
        }
    }
}

fn is_aggregate_kind(kind: TypeKind) -> bool {
    matches!(kind, TypeKind::Record | TypeKind::Enum | TypeKind::Array)
}

fn is_ref_like(ty: &Rty) -> bool {
    matches!(ty, Rty::RawPointer | Rty::NonNull)
}

fn arith_type(ty: &Rty) -> Option<ArithType> {
    match ty {
        Rty::Bool => Some(ArithType::Bool),
        Rty::Usize => Some(ArithType::U32),
        Rty::Isize => Some(ArithType::I32),
        Rty::Int { bits, signed } => match (*bits, *signed) {
            (8, false) => Some(ArithType::U8),
            (16, false) => Some(ArithType::U16),
            (32, false) => Some(ArithType::U32),
            (64, false) => Some(ArithType::U64),
            (8, true) => Some(ArithType::I8),
            (16, true) => Some(ArithType::I16),
            (32, true) => Some(ArithType::I32),
            (64, true) => Some(ArithType::I64),
            _ => None,
        },
        _ => None,
    }
}

fn scalar_size(ty: &Rty) -> Option<u32> {
    match ty {
        Rty::Unit => Some(0),
        Rty::Bool => Some(1),
        Rty::Int { bits, .. } => Some(bits / 8),
        Rty::Usize | Rty::Isize | Rty::RawPointer | Rty::NonNull => Some(4),
        _ => None,
    }
}

fn canonical_width(
    bits: u128,
    width: u32,
    signed: bool,
    allow_sign_extension: bool,
) -> Result<u64, LowerError> {
    if width == 0 || width > 64 {
        return Err(gate(
            RejectionReason::Int128,
            format!("unsupported scalar width {width}"),
        ));
    }
    let mask: u128 = if width == 64 {
        u64::MAX as u128
    } else {
        (1u128 << width) - 1
    };
    let low = bits & mask;
    if bits == low {
        return Ok(low as u64);
    }
    if allow_sign_extension && signed {
        let negative = (low & (1u128 << (width - 1))) != 0;
        if negative {
            let ext128 = low | (!0u128 << width);
            if bits == ext128 {
                return Ok(low as u64);
            }
            if width < 64 {
                let ext64 = low | (u64::MAX as u128 & !mask);
                if bits == ext64 {
                    return Ok(low as u64);
                }
            }
        }
    }
    Err(gate(
        RejectionReason::InvalidConstant,
        format!("non-canonical scalar constant bits for {width}-bit type"),
    ))
}

fn canonical_scalar(ty: &Rty, bits: u128, allow_sign_extension: bool) -> Result<u64, LowerError> {
    match ty {
        Rty::Unit => {
            if bits == 0 {
                Ok(0)
            } else {
                Err(gate(
                    RejectionReason::InvalidConstant,
                    "Unit constant must be zero",
                ))
            }
        }
        Rty::Bool => {
            if bits <= 1 {
                Ok(bits as u64)
            } else {
                Err(gate(
                    RejectionReason::InvalidConstant,
                    "Bool constant is not 0 or 1",
                ))
            }
        }
        Rty::Int {
            bits: width,
            signed,
        } => canonical_width(bits, *width, *signed, allow_sign_extension),
        Rty::Usize => canonical_width(bits, 32, false, allow_sign_extension),
        Rty::Isize => canonical_width(bits, 32, true, allow_sign_extension),
        Rty::RawPointer => {
            if bits == 0 {
                Ok(0)
            } else {
                Err(gate(
                    RejectionReason::RelocatableStatic,
                    "non-zero pointer scalar constant",
                ))
            }
        }
        Rty::NonNull => {
            if bits == 0 {
                Err(gate(
                    RejectionReason::InvalidConstant,
                    "zero NonNull scalar constant",
                ))
            } else {
                Err(gate(
                    RejectionReason::RelocatableStatic,
                    "non-zero pointer scalar constant",
                ))
            }
        }
        other => Err(gate(
            RejectionReason::InvalidConstant,
            format!("constant type {other:?} is not scalar"),
        )),
    }
}

fn canonical_switch_key_for(key: &u128, ty: &Rty) -> Option<u64> {
    let (width, signed) = match ty {
        Rty::Bool => (1u32, false),
        Rty::Int { bits, signed } => (*bits, *signed),
        Rty::Usize | Rty::RawPointer | Rty::NonNull => (32, false),
        Rty::Isize => (32, true),
        _ => return None,
    };
    if width == 0 || width > 64 {
        return None;
    }
    let mask: u128 = if width == 64 {
        u64::MAX as u128
    } else {
        (1u128 << width) - 1
    };
    let low = *key & mask;
    if !signed {
        return if *key == low { Some(low as u64) } else { None };
    }
    if *key == low {
        return Some(low as u64);
    }
    let negative = (low & (1u128 << (width - 1))) != 0;
    let extended_128 = if negative {
        low | (!0u128 << width)
    } else {
        low
    };
    if *key == extended_128 {
        return Some(low as u64);
    }
    if width < 64 && *key <= u64::MAX as u128 {
        let extended_64 = if negative {
            low | (u64::MAX as u128 & !mask)
        } else {
            low
        };
        if *key == extended_64 {
            return Some(low as u64);
        }
    }
    None
}

fn resolve_fixups(state: &mut FuncState) -> Result<(), LowerError> {
    let boundaries: BTreeSet<usize> = state
        .insns
        .iter()
        .map(|insn| insn.offset as usize)
        .collect();
    for fixup in &state.fixups {
        let target = *state
            .labels
            .get(&fixup.label)
            .ok_or_else(|| malformed(format!("branch label {} was never bound", fixup.label)))?;
        if target >= state.code.len() || !boundaries.contains(&target) {
            return Err(malformed(format!(
                "branch target {target} is not an instruction start inside the function"
            )));
        }
        let end = fixup
            .operand_offset
            .checked_add(4)
            .ok_or_else(|| malformed("branch operand offset overflow"))?;
        if end > state.code.len() {
            return Err(malformed("branch operand is outside the function code"));
        }
        let target = u32::try_from(target)
            .map_err(|_| malformed("branch target does not fit a u32 byte offset"))?;
        state.code[fixup.operand_offset..end].copy_from_slice(&target.to_le_bytes());
    }
    Ok(())
}

fn target_index(
    state: &FuncState,
    boundaries: &BTreeMap<u32, usize>,
    label: u32,
) -> Result<usize, LowerError> {
    let offset = state
        .labels
        .get(&label)
        .copied()
        .ok_or_else(|| malformed(format!("flow label {label} was never bound")))?;
    let offset = u32::try_from(offset)
        .map_err(|_| malformed("flow target does not fit a u32 byte offset"))?;
    boundaries
        .get(&offset)
        .copied()
        .ok_or_else(|| malformed(format!("flow target {offset} is not an instruction start")))
}

fn compute_max_stack(state: &FuncState) -> Result<u32, LowerError> {
    if state.insns.is_empty() {
        return Err(malformed("a function has no instructions"));
    }
    let mut boundaries: BTreeMap<u32, usize> = BTreeMap::new();
    for (index, insn) in state.insns.iter().enumerate() {
        if boundaries.insert(insn.offset, index).is_some() {
            return Err(malformed("two instructions share a start offset"));
        }
    }
    let mut depths: Vec<Option<(u32, u32)>> = vec![None; state.insns.len()];
    depths[0] = Some((0, 0));
    let mut work: Vec<usize> = vec![0];
    let mut max_stack: u32 = 0;
    while let Some(index) = work.pop() {
        let (depth, storage) = depths[index].ok_or_else(|| malformed("missing dataflow state"))?;
        let insn = &state.insns[index];
        if depth < insn.pops {
            return Err(malformed(format!(
                "operand stack underflows at byte offset {} (have {depth}, need {})",
                insn.offset, insn.pops
            )));
        }
        let after = depth
            .checked_sub(insn.pops)
            .and_then(|value| value.checked_add(insn.pushes))
            .ok_or_else(|| malformed("operand stack depth overflow"))?;
        max_stack = max_stack.max(after);
        let after_storage = if insn.storage_delta > 0 {
            storage
                .checked_add(insn.storage_delta as u32)
                .ok_or_else(|| malformed("storage stack depth overflow"))?
        } else if insn.storage_delta < 0 {
            let drop = insn.storage_delta.unsigned_abs() as u32;
            if storage < drop {
                return Err(malformed("FREE_STORAGE underflows active storage"));
            }
            storage - drop
        } else {
            storage
        };
        let mut successors: Vec<usize> = Vec::new();
        match &insn.flow {
            InsFlow::Terminate => {}
            InsFlow::Fallthrough => {
                if index + 1 >= state.insns.len() {
                    return Err(malformed("function falls past its final instruction"));
                }
                successors.push(index + 1);
            }
            InsFlow::Jump(label) => {
                successors.push(target_index(state, &boundaries, *label)?);
            }
            InsFlow::CondJump(label) => {
                successors.push(target_index(state, &boundaries, *label)?);
                if index + 1 >= state.insns.len() {
                    return Err(malformed("conditional branch falls past the function end"));
                }
                successors.push(index + 1);
            }
            InsFlow::Switch(labels) => {
                for &label in labels {
                    successors.push(target_index(state, &boundaries, label)?);
                }
            }
        }
        for successor in successors {
            let successor_state = (after, after_storage);
            match depths[successor] {
                None => {
                    depths[successor] = Some(successor_state);
                    work.push(successor);
                }
                Some(previous) if previous != successor_state => {
                    return Err(malformed(format!(
                        "inconsistent stack/storage depth at instruction {successor}: {previous:?} then {successor_state:?}"
                    )));
                }
                Some(_) => {}
            }
        }
    }
    Ok(max_stack)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::example;
    use crate::mir::{Entry, IntTy, Repr, TypeDefinition};
    use vm_spec::bytecode::{parse_container, section_slice, SectionTag};

    fn function(id: u64, name: &str, result: Ty, body: Body) -> Function {
        Function {
            id,
            name: name.to_string(),
            generics: Generics {
                parameter_count: 0,
                terms: Vec::new(),
            },
            parameters: Vec::new(),
            result,
            variables: Vec::new(),
            entry: Entry::Start,
            body,
        }
    }

    #[test]
    fn lowers_the_canonical_add_example() {
        let lowered = lower_program(&example::add_program()).expect("add lowers");
        assert_eq!(lowered.entry_points, vec![0]);
        assert_eq!(lowered.proof_status, ProofStatus::Unproven);
        assert_eq!(lowered.image, example::add_image());
        assert_eq!(lowered.encode(), example::add_container());
        assert!(parse_container(&lowered.encode()).is_ok());
    }

    #[test]
    fn calls_use_sorted_specialized_function_indices() {
        let helper = function(
            2,
            "aaa_helper",
            Ty::Int(IntTy::U32),
            vec![Statement::Return(Operand::Constant(Ty::Int(IntTy::U32), 7))],
        );
        let mut root = function(
            1,
            "zzz_root",
            Ty::Int(IntTy::U32),
            vec![
                Statement::Call(0, FunctionRef::Function(2, Vec::new()), Vec::new()),
                Statement::Return(Operand::Copy(0)),
            ],
        );
        root.variables = vec![Ty::Int(IntTy::U32)];
        let program = MirProgram {
            functions: vec![root, helper],
            declarations: Vec::new(),
            roots: vec![1],
            target: crate::mir::TargetProfile::RATTLE_VM_V1,
        };
        let lowered = lower_program(&program).expect("program lowers");
        assert_eq!(lowered.entry_points, vec![1]);
        assert_eq!(lowered.image.exports[0].func_idx, 1);
        assert_eq!(lowered.image.functions.len(), 2);
        assert_eq!(lowered.image.functions[0].code_len, 8);
        assert_eq!(lowered.image.functions[1].code_offset, 8);
        assert_eq!(lowered.image.functions[1].code_len, 20);
        assert_eq!(
            &lowered.image.code[8..14],
            &[0x00, 0x07, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(lowered.image.consts[0].value, 7);
    }

    #[test]
    fn unit_fallthrough_returns_the_unit_constant() {
        let program = MirProgram {
            functions: vec![function(1, "noop", Ty::Unit, Vec::new())],
            declarations: Vec::new(),
            roots: vec![1],
            target: crate::mir::TargetProfile::RATTLE_VM_V1,
        };
        let lowered = lower_program(&program).expect("unit function lowers");
        assert_eq!(lowered.image.code.len(), 8);
        assert_eq!(lowered.image.functions[0].return_ty, 0);
        assert_eq!(lowered.image.consts, vec![ConstEntry { ty: 0, value: 0 }]);
        assert_eq!(lowered.image.functions[0].max_stack, 1);
        assert_eq!(&lowered.image.code[0..2], &[0x00, 0x01]);
        assert_eq!(&lowered.image.code[6..8], &[0x00, 0x00]);
    }

    #[test]
    fn non_unit_fallthrough_is_rejected() {
        let program = MirProgram {
            functions: vec![function(1, "bad", Ty::Bool, Vec::new())],
            declarations: Vec::new(),
            roots: vec![1],
            target: crate::mir::TargetProfile::RATTLE_VM_V1,
        };
        assert!(lower_program(&program).is_err());
    }

    #[test]
    fn block_exit_and_empty_loop_resolve_to_instruction_starts() {
        let unit_with_exit = function(
            1,
            "exit_block",
            Ty::Unit,
            vec![Statement::Block(vec![Statement::Exit(0)])],
        );
        let looper = function(2, "empty_loop", Ty::Unit, vec![Statement::Loop(Vec::new())]);
        let program = MirProgram {
            functions: vec![unit_with_exit, looper],
            declarations: Vec::new(),
            roots: vec![1, 2],
            target: crate::mir::TargetProfile::RATTLE_VM_V1,
        };
        let lowered = lower_program(&program).expect("control flow lowers");
        assert_eq!(lowered.image.code.len(), 20);
        assert_eq!(
            &lowered.image.code[..6],
            &[0x01, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            &lowered.image.code[6..12],
            &[0x04, 0x00, 0x06, 0x00, 0x00, 0x00]
        );
        assert_eq!(lowered.image.functions.len(), 2);
        let container = lowered.encode();
        let (header, entries) = parse_container(&container).expect("canonical container");
        let code_bytes = section_slice(&container, &entries, SectionTag::Code);
        assert_eq!(header.bytecode_version, vm_spec::BYTECODE_VERSION_V1);
        assert_eq!(code_bytes.expect("code"), lowered.image.code.as_slice());
    }

    #[test]
    fn repeat_statics_and_record_constants_are_encoded() {
        let pair = Declaration {
            id: 9,
            name: "Pair".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: Generics {
                    parameter_count: 0,
                    terms: Vec::new(),
                },
                variants: vec![vec![Ty::Int(IntTy::U16), Ty::Int(IntTy::U32)]],
                repr: Repr::default(),
                hides_niche: false,
            }),
        };
        let pair_static = Static {
            id: 2,
            name: "PAIR".to_string(),
            terms: vec![Term::Named(9, Vec::new())],
            ty: Ty::Term(0),
            initial: Constant::Aggregate(
                Ty::Term(0),
                0,
                vec![
                    Constant::Scalar(Ty::Int(IntTy::U16), 0x1122),
                    Constant::Scalar(Ty::Int(IntTy::U32), 0xAABBCCDD),
                ],
            ),
            writable: false,
        };
        let bytes_static = Static {
            id: 3,
            name: "BYTES".to_string(),
            terms: Vec::new(),
            ty: Ty::Int(IntTy::U32),
            initial: Constant::Scalar(Ty::Int(IntTy::U32), 0x55667788),
            writable: false,
        };
        let mut root = function(
            1,
            "root",
            Ty::Usize,
            vec![
                Statement::Assign(0, Rvalue::StaticPointer(2)),
                Statement::Assign(1, Rvalue::StaticPointer(3)),
                Statement::Return(Operand::Constant(Ty::Usize, 0)),
            ],
        );
        root.variables = vec![Ty::RawPointer, Ty::RawPointer];
        let program = MirProgram {
            functions: vec![root],
            declarations: vec![
                pair,
                Declaration {
                    id: pair_static.id,
                    name: pair_static.name.clone(),
                    kind: DeclarationKind::Static(pair_static),
                },
                Declaration {
                    id: bytes_static.id,
                    name: bytes_static.name.clone(),
                    kind: DeclarationKind::Static(bytes_static),
                },
            ],
            roots: vec![1],
            target: crate::mir::TargetProfile::RATTLE_VM_V1,
        };
        let lowered = lower_program(&program).expect("statics lower");
        assert_eq!(lowered.image.statics.len(), 2);
        let pair_entry = &lowered.image.statics[1];
        let bytes_entry = &lowered.image.statics[0];
        assert_eq!(bytes_entry.bytes, 0x55667788u32.to_le_bytes());
        assert_eq!(pair_entry.size, 8);
        assert_eq!(pair_entry.bytes, [0x22, 0x11, 0, 0, 0xDD, 0xCC, 0xBB, 0xAA]);
        assert_eq!(pair_entry.offset, 4);
        let pair_index = lowered
            .image
            .types
            .iter()
            .position(|ty| ty.kind == TypeKind::Record)
            .expect("record type");
        let pair_layout = &lowered.image.types[pair_index];
        assert_eq!(pair_layout.size, 8);
        assert_eq!(pair_layout.align, 4);
    }

    #[test]
    fn option_nonnull_is_rejected_as_a_niche_plan() {
        let declaration = Declaration {
            id: 9,
            name: "OptionPtr".to_string(),
            kind: DeclarationKind::Type(TypeDefinition {
                generics: Generics {
                    parameter_count: 0,
                    terms: Vec::new(),
                },
                variants: vec![Vec::new(), vec![Ty::NonNull]],
                repr: Repr::default(),
                hides_niche: false,
            }),
        };
        let mut root = function(
            1,
            "root",
            Ty::Usize,
            vec![Statement::Return(Operand::Constant(Ty::Usize, 0))],
        );
        root.generics.terms = vec![Term::Named(9, Vec::new())];
        root.variables = vec![Ty::Term(0)];
        let program = MirProgram {
            functions: vec![root],
            declarations: vec![declaration],
            roots: vec![1],
            target: crate::mir::TargetProfile::RATTLE_VM_V1,
        };
        let err = lower_program(&program).expect_err("niche layout must reject");
        match err {
            LowerError::Gate(failure) => {
                assert_eq!(failure.reason, RejectionReason::LayoutNotRepresentable)
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn storage_return_frees_active_blocks() {
        let mut root = function(
            1,
            "stored",
            Ty::Usize,
            vec![Statement::WithStorage(
                0,
                Ty::Usize,
                vec![Statement::Return(Operand::Copy(0))],
            )],
        );
        root.variables = vec![Ty::RawPointer];
        let program = MirProgram {
            functions: vec![root],
            declarations: Vec::new(),
            roots: vec![1],
            target: crate::mir::TargetProfile::RATTLE_VM_V1,
        };
        let lowered = lower_program(&program).expect("storage function lowers");
        assert_eq!(lowered.image.functions[0].max_storage_depth, 1);
        assert_eq!(
            &lowered.image.code[..10],
            &[0x04, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        assert!(lowered
            .image
            .code
            .windows(2)
            .any(|window| window == [0x05, 0x03]));
        assert_eq!(
            &lowered.image.code[lowered.image.code.len() - 2..],
            &[0x00, 0x00]
        );
        assert!(lowered.image.code.len() < 80);
    }
}
