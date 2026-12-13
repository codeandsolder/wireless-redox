// SPDX-License-Identifier: GPL-2.0-only
//! Checked decoder of stripped ucode v2/v3 bytecode dependency references.
use super::{Result, invalid};
use std::collections::{BTreeMap, BTreeSet};

pub type Imports = BTreeMap<String, BTreeSet<String>>;

const OPCODES: &[&str] = &[
    "NOOP", "LOAD", "LOAD8", "LOAD16", "LOAD32", "LTHIS", "LREXP", "LNULL", "LTRUE", "LFALSE",
    "LLOC", "LUPV", "LVAR", "LVAL", "PVAL", "CLFN", "ARFN", "SLOC", "SUPV", "SVAR", "SVAL", "ULOC",
    "UUPV", "UVAR", "UVAL", "NARR", "PARR", "MARR", "NOBJ", "SOBJ", "MOBJ", "BOR", "BXOR", "BAND",
    "EQS", "NES", "EQ", "NE", "LT", "LE", "GT", "GE", "IN", "LSHIFT", "RSHIFT", "ADD", "SUB",
    "MUL", "DIV", "MOD", "EXP", "NOT", "COMPL", "PLUS", "MINUS", "JMP", "JMPZ", "JMPNT", "COPY",
    "POP", "CUPV", "RETURN", "CALL", "PRINT", "NEXTK", "NEXTKV", "DELETE", "IMPORT", "EXPORT",
    "DYNLOAD", "STCALL",
];

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        let (data, rest) = self
            .0
            .split_at_checked(size)
            .ok_or_else(|| invalid("truncated ucode bytecode"))?;
        self.0 = rest;
        Ok(data)
    }

    fn integer(&mut self, size: usize) -> Result<usize> {
        Ok(self
            .take(size)?
            .iter()
            .fold(0, |n, &byte| (n << 8) | usize::from(byte)))
    }

    fn count(&mut self, stride: usize) -> Result<usize> {
        self.integer(4)?
            .checked_mul(stride)
            .ok_or_else(|| invalid("ucode count overflow").into())
    }

    fn vector(&mut self, size: Option<usize>) -> Result<&'a [u8]> {
        let size = match size {
            Some(n) => n,
            None => self.integer(4)?,
        };
        let data = self.take(size)?;
        self.take((4 - size % 4) % 4)?;
        Ok(data)
    }
}

fn string_constant(tagged: u64, data: &[u8]) -> Result<Option<Vec<u8>>> {
    match tagged & 7 {
        4 => {
            let size = usize::try_from((tagged >> 3) & 31)?;
            let bytes = (tagged >> 8).to_le_bytes();
            if size > 7 {
                return Err(invalid("invalid short ucode string").into());
            }
            Ok(Some(bytes[..size].to_vec()))
        }
        5 => {
            let start = usize::try_from(tagged >> 3)?;
            let mut reader = Reader(
                data.get(start..)
                    .ok_or_else(|| invalid("invalid ucode constant offset"))?,
            );
            let len = reader.integer(4)?;
            Ok(Some(reader.take(len)?.to_vec()))
        }
        _ => Ok(None),
    }
}

fn module(bytes: &[u8]) -> Result<String> {
    let name = std::str::from_utf8(bytes)?;
    if !name.split('.').all(|part| {
        !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    }) {
        return Err(invalid("unsupported ucode module name").into());
    }
    Ok(name.to_owned())
}

fn operand_size(name: &str) -> usize {
    match name {
        "LOAD8" | "UVAL" | "COPY" => 1,
        "LOAD16" => 2,
        "LOAD" | "LOAD32" | "LREXP" | "LLOC" | "LVAR" | "LUPV" | "CLFN" | "ARFN" | "SLOC"
        | "SUPV" | "SVAR" | "ULOC" | "UUPV" | "UVAR" | "NARR" | "PARR" | "NOBJ" | "SOBJ"
        | "JMP" | "JMPZ" | "JMPNT" | "CALL" | "IMPORT" | "EXPORT" | "DYNLOAD" | "STCALL" => 4,
        _ => 0,
    }
}

fn constant(constants: &[Option<Vec<u8>>], index: usize) -> Result<Option<&[u8]>> {
    Ok(constants
        .get(index)
        .ok_or_else(|| invalid("invalid ucode constant index"))?
        .as_deref())
}

fn instructions(
    mut stream: Reader<'_>,
    version: usize,
    functions: &[(usize, &[u8])],
    constants: &[Option<Vec<u8>>],
    imports: &mut Imports,
) -> Result<Vec<(&'static str, usize)>> {
    let mut decoded = Vec::new();
    while !stream.0.is_empty() {
        let opcode = stream.integer(1)?;
        let name = *OPCODES
            .get(opcode)
            .ok_or_else(|| invalid("unsupported ucode opcode"))?;
        if version == 2 && name == "STCALL" {
            return Err(invalid("unsupported ucode opcode").into());
        }
        let operand = stream.integer(operand_size(name))?;
        match name {
            "CLFN" | "ARFN" => {
                let function = operand
                    .checked_sub(1)
                    .and_then(|i| functions.get(i))
                    .ok_or_else(|| invalid("invalid ucode closure index"))?;
                stream.take(function.0 * 4)?;
            }
            "CALL" => {
                stream.take(((operand >> 16) & 0x7fff) * 2)?;
            }
            "IMPORT" if operand >> 16 == 0xffff => {
                stream.take(2 + (operand & 0xffff) * 4)?;
            }
            "DYNLOAD" if operand & 0xffff != 0 => {
                let Some(&("LOAD", module_index)) = decoded.last() else {
                    return Err(invalid("unresolved named ucode import").into());
                };
                let name = module(
                    constant(constants, module_index)?
                        .ok_or_else(|| invalid("invalid named ucode import"))?,
                )?;
                let keys = imports.entry(name).or_default();
                for _ in 0..(operand & 0xffff) {
                    let key = constant(constants, stream.integer(4)?)?
                        .ok_or_else(|| invalid("invalid named ucode import"))?;
                    keys.insert(std::str::from_utf8(key)?.to_owned());
                }
            }
            _ => {}
        }
        decoded.push((name, operand));
    }
    Ok(decoded)
}

pub fn requirements(program: &[u8]) -> Result<(BTreeSet<String>, Imports)> {
    let mut reader = Reader(program);
    if reader.integer(4)? != 0x1b75_6362 {
        return Err(invalid("not serialized ucode bytecode").into());
    }
    let flags = reader.integer(4)?;
    let version = flags >> 24;
    if !matches!(version, 2 | 3) || flags & 0x00ff_fff7 != 0 {
        return Err(invalid("unsupported or unstripped ucode bytecode").into());
    }
    let len = reader.count(8)?;
    let indexes = reader.take(len)?;
    let len = reader.integer(4)?;
    let data = reader.take(len)?;
    let constants = indexes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|bytes| string_constant(u64::from_be_bytes(*bytes), data))
        .collect::<Result<Vec<_>>>()?;
    if flags & 8 != 0 {
        for _ in 0..reader.integer(4)? {
            let len = reader.integer(4)?;
            if len != 0xffff_ffff {
                reader.vector(Some(len))?;
            }
        }
    }
    let mut functions = Vec::new();
    for _ in 0..reader.integer(4)? {
        let flags = reader.integer(4)?;
        if flags & !0x8f != 0 {
            return Err(invalid("unsupported ucode function flags").into());
        }
        reader.take(2)?;
        let upvalues = reader.integer(2)?;
        reader.take(8)?;
        let code = reader.vector(None)?;
        if flags & 8 != 0 {
            let size = reader.count(16)?;
            reader.take(size)?;
        }
        functions.push((if flags & 128 == 0 { upvalues } else { 0 }, code));
    }
    if !reader.0.is_empty() {
        return Err(invalid("trailing ucode bytecode").into());
    }
    let mut required = BTreeSet::new();
    let mut imports = Imports::new();
    for &(_, code) in &functions {
        let code = instructions(Reader(code), version, &functions, &constants, &mut imports)?;
        for (i, &(name, operand)) in code.iter().enumerate() {
            let arg = match name {
                "LVAR" if constant(&constants, operand)? == Some(b"require") => {
                    let Some([("LOAD", index), ("CALL", 1)]) = code.get(i + 1..i + 3) else {
                        return Err(invalid("unresolved global ucode require reference").into());
                    };
                    constant(&constants, *index)?
                }
                "STCALL" if operand >> 16 == 40 => {
                    let Some(&("LOAD", index)) = i.checked_sub(1).and_then(|j| code.get(j)) else {
                        return Err(invalid("unresolved ucode require argument").into());
                    };
                    if operand & 0xffff != 1 {
                        return Err(invalid("unresolved ucode require argument").into());
                    }
                    constant(&constants, index)?
                }
                _ => continue,
            };
            required.insert(module(
                arg.ok_or_else(|| invalid("unresolved ucode require argument"))?,
            )?);
        }
    }
    Ok((required, imports))
}
