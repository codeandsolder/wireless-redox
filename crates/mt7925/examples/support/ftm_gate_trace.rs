// SPDX-License-Identifier: GPL-2.0-only
//! Check complete hardware gate transitions, not only final register values.

use super::{Result, read_source, require, word, words};
use std::path::Path;

const MASK: u32 = 0x2000_0002;
const GATES: [u32; 4] = [0x8308_0004, 0x8308_0008, 0x8309_0004, 0x8309_0008];

fn verify(trace: &[u8]) -> Result<usize> {
    let (raw, tail) = trace.as_chunks::<16>();
    require(
        !raw.is_empty() && tail.is_empty(),
        "invalid gate trace extent",
    )?;
    let ops = raw
        .iter()
        .map(|r| words::<4>(r, 0))
        .collect::<Result<Vec<_>>>()?;
    let mut baseline = [None; 4];
    // Establish the original disabled state from the first observed
    // value of each gate, before its first write.
    for &[address, value, op, _] in &ops {
        if let Some(i) = GATES.iter().position(|&a| a == address)
            && baseline[i].is_none()
        {
            require(
                op == 0 && value & MASK == 0,
                "missing disabled gate baseline",
            )?;
            baseline[i] = Some(value);
        }
    }
    require(baseline.iter().all(Option::is_some), "missing logical gate")?;
    let mut state = [0; 4];
    let mut enabled = [false; 4];
    let mut reads = [None; 4];
    let mut writes = 0;
    for (index, &[address, value, op, batch]) in ops.iter().enumerate() {
        require(op <= 1, "trace contains synthetic or omitted operation")?;
        let Some(i) = GATES.iter().position(|&a| a == address) else {
            continue;
        };
        if op == 0 {
            require(value & MASK == state[i], "unexpected gate state change")?;
            reads[i] = Some((value, batch));
            continue;
        }
        let (before, read_batch) = reads[i].take().ok_or("gate write without original read")?;
        require(
            read_batch == batch && (before ^ value) & !MASK == 0,
            "gate write changed unrelated bits",
        )?;
        require(
            value & MASK == 0 || value & MASK == MASK,
            "gate bit omitted",
        )?;
        let &[next_address, next_value, next_op, next_batch] =
            ops.get(index + 1).ok_or("gate write without readback")?;
        require(
            next_address == address
                && next_op == 0
                && next_batch == batch
                && next_value & MASK == value & MASK,
            "gate write without exact readback",
        )?;
        state[i] = value & MASK;
        enabled[i] |= state[i] == MASK;
        require(
            state[i & !1] & 2 == 0 || state[i | 1] & 2 != 0,
            "counter-stalling intermediate gate state",
        )?;
        writes += 1;
    }
    require(
        enabled.into_iter().all(|v| v) && state == [0; 4],
        "gates not enabled and restored",
    )?;
    Ok(writes)
}

pub fn analyze(path: &Path, native_session: bool) -> Result<()> {
    if native_session && !path.join("burst-receipts.bin").exists() {
        let capture = read_source(path, "native-capture.bin")?;
        let result = read_source(path, "native-result.bin")?;
        let trace = read_source(path, "native-trace.bin")?;
        require(
            capture.len() == 192
                && result.len() == 48
                && word(&capture, 120)? == 1
                && words::<3>(&result, 0)? == [1, 0, 0],
            "single transaction did not complete and retire",
        )?;
        require(
            usize::try_from(word(&capture, 104)?).ok() == Some(trace.len() / 16),
            "single trace count mismatch",
        )?;
        println!("clock_safe_gates\t1\t{}", verify(&trace)?);
        return Ok(());
    }
    let mut writes = if native_session {
        0
    } else {
        let warm = read_source(path, "repeat-first-capture.bin")?;
        let warm_result = read_source(path, "repeat-first-result.bin")?;
        let warm_trace = read_source(path, "repeat-first-trace.bin")?;
        require(
            warm.len() == 192
                && warm_result.len() == 48
                && word(&warm, 120)? == 1
                && words::<3>(&warm_result, 0)? == [1, 0, 0],
            "warmup did not complete and retire",
        )?;
        require(
            usize::try_from(word(&warm, 104)?).ok() == Some(warm_trace.len() / 16),
            "warm trace count mismatch",
        )?;
        verify(&warm_trace)?
    };
    let raw = read_source(path, "burst-receipts.bin")?;
    let (receipts, tail) = raw.as_chunks::<248>();
    require(
        !receipts.is_empty() && tail.is_empty(),
        "invalid gate receipt extent",
    )?;
    let trace = read_source(path, "burst-trace.bin")?;
    let (entries, tail) = trace.as_chunks::<16>();
    require(tail.is_empty(), "invalid burst trace extent")?;
    let mut offset = 0;
    for receipt in receipts {
        require(
            word(receipt, 120)? == 1 && words::<3>(receipt, 192)? == [1, 0, 0],
            "gate receipt did not complete and retire",
        )?;
        let start = usize::try_from(word(receipt, 240)?).map_err(|_| "trace start")?;
        let count = usize::try_from(word(receipt, 244)?).map_err(|_| "trace count")?;
        require(
            start == offset && word(receipt, 244)? == word(receipt, 104)?,
            "gate receipt trace extent mismatch",
        )?;
        offset = start.checked_add(count).ok_or("trace overflow")?;
        require(offset <= entries.len(), "gate trace out of bounds")?;
        writes += verify(&trace[start * 16..offset * 16])?;
    }
    require(offset == entries.len(), "unowned gate trace operations")?;
    println!(
        "clock_safe_gates\t{}\t{writes}",
        receipts.len() + usize::from(!native_session)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trace(order: [usize; 4], omit: bool, missing_readback: bool) -> Vec<u8> {
        let mut data = Vec::new();
        let mut state = [0; 4];
        for i in order.into_iter().chain([0, 1, 2, 3]) {
            let value = if state[i] == 0 {
                if omit { 0x2000_0000 } else { MASK }
            } else {
                0
            };
            for op in [[GATES[i], state[i], 0, 1], [GATES[i], value, 1, 1]] {
                for word in op {
                    data.extend_from_slice(&word.to_le_bytes());
                }
            }
            if !missing_readback {
                for word in [GATES[i], value, 0, 1] {
                    data.extend_from_slice(&word.to_le_bytes());
                }
            }
            state[i] = value;
        }
        data
    }

    #[test]
    fn rejects_counter_stall_despite_equal_endpoints() {
        assert_eq!(verify(&trace([1, 0, 3, 2], false, false)), Ok(8));
        assert!(verify(&trace([0, 1, 2, 3], false, false)).is_err());
    }

    #[test]
    fn rejects_omitted_gate_and_unverified_write() {
        assert!(verify(&trace([1, 0, 3, 2], true, false)).is_err());
        assert!(verify(&trace([1, 0, 3, 2], false, true)).is_err());
    }
}
