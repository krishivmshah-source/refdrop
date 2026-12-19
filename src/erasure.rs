//! Iterative Peeling 2D XOR Parity Erasure Coder
//.
//! Splits a sealed dead-drop envelope into `K` fixed-size data shards plus `R` overlapping
//! parity equation shards (row stripes, column stripes, and diagonal stripes).
//! Whenever a subset of DNS TXT UDP packets or Git ref shards are lost in transit,
//! the iterative peeling decoder repeatedly solves degree-1 parity equations until all `K`
//! original data shards are recovered bit-for-bit.

#[derive(Debug, Clone)]
pub struct ErasureShard {
    pub shard_id: u16,
    pub total_data_shards: u16,
    pub original_len: u32,
    /// Indices of data shards `0..K` XOR-combined into `payload` (length 1 for systematic data shards).
    pub equation_members: Vec<u16>,
    pub payload: Vec<u8>,
}

pub fn encode_striped_shards(data: &[u8], shard_bytes: usize) -> Vec<ErasureShard> {
    assert!(shard_bytes >= 8);
    let k = ((data.len().max(1) + shard_bytes - 1) / shard_bytes).max(4);
    let mut blocks = vec![vec![0u8; shard_bytes]; k];

    for (i, &b) in data.iter().enumerate() {
        blocks[i / shard_bytes][i % shard_bytes] = b;
    }

    let mut out = Vec::new();
    let orig_len = data.len() as u32;

    // 1. Systematic data shards (0..k)
    for (idx, blk) in blocks.iter().enumerate() {
        out.push(ErasureShard {
            shard_id: idx as u16,
            total_data_shards: k as u16,
            original_len: orig_len,
            equation_members: vec![idx as u16],
            payload: blk.clone(),
        });
    }

    // 2. Pairwise window parities + stride-2 parities + global parity
    let mut recipes: Vec<Vec<u16>> = Vec::new();
    for pair_start in (0..k).step_by(2) {
        let mut eq = vec![pair_start as u16];
        if pair_start + 1 < k {
            eq.push((pair_start + 1) as u16);
        }
        recipes.push(eq);
    }
    let evens: Vec<u16> = (0..k).filter(|i| i % 2 == 0).map(|i| i as u16).collect();
    let odds: Vec<u16> = (0..k).filter(|i| i % 2 == 1).map(|i| i as u16).collect();
    let diag_a: Vec<u16> = (0..k).filter(|i| i % 3 == 0).map(|i| i as u16).collect();
    let diag_b: Vec<u16> = (0..k).filter(|i| i % 3 == 1).map(|i| i as u16).collect();
    let all: Vec<u16> = (0..k).map(|i| i as u16).collect();

    for r in [evens, odds, diag_a, diag_b, all] {
        if !r.is_empty() {
            recipes.push(r);
        }
    }

    for (p_offset, members) in recipes.into_iter().enumerate() {
        let mut xor_buf = vec![0u8; shard_bytes];
        for &m in &members {
            for (dst, &src) in xor_buf.iter_mut().zip(blocks[m as usize].iter()) {
                *dst ^= src;
            }
        }
        out.push(ErasureShard {
            shard_id: (k + p_offset) as u16,
            total_data_shards: k as u16,
            original_len: orig_len,
            equation_members: members,
            payload: xor_buf,
        });
    }
    out
}

/// Peeling belief-propagation decoder: reconstructs the original byte buffer from an arbitrary
/// surviving subset of data + parity shards.
pub fn decode_peeling(surviving: &[ErasureShard]) -> Result<Vec<u8>, &'static str> {
    let Some(first) = surviving.first() else {
        return Err("no shards received");
    };
    let k = first.total_data_shards as usize;
    let shard_bytes = first.payload.len();
    let orig_len = first.original_len as usize;

    let mut known: Vec<Option<Vec<u8>>> = vec![None; k];
    let mut equations: Vec<(Vec<u16>, Vec<u8>)> = surviving
        .iter()
        .map(|s| (s.equation_members.clone(), s.payload.clone()))
        .collect();

    let mut progress = true;
    while progress {
        progress = false;
        for (members, buf) in equations.iter_mut() {
            // Peel already-known variables out of this parity equation
            let mut remaining = Vec::with_capacity(members.len());
            for &m in members.iter() {
                if let Some(val) = &known[m as usize] {
                    for (dst, &src) in buf.iter_mut().zip(val.iter()) {
                        *dst ^= src;
                    }
                } else {
                    remaining.push(m);
                }
            }
            *members = remaining;

            if members.len() == 1 {
                let solved_idx = members[0] as usize;
                if known[solved_idx].is_none() {
                    known[solved_idx] = Some(buf.clone());
                    members.clear();
                    progress = true;
                }
            }
        }
    }

    if known.iter().any(|slot| slot.is_none()) {
        return Err("insufficient shards - erasure threshold exceeded");
    }

    let mut assembled = Vec::with_capacity(k * shard_bytes);
    for slot in known {
        assembled.extend_from_slice(&slot.unwrap());
    }
    assembled.truncate(orig_len);
    Ok(assembled)
}
