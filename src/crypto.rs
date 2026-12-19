//! Pure-Rust Cryptographic Primitives from First Principles (Zero External Crates):
//! - FIPS 180-4 SHA-256
//! - RFC 2104 HMAC-SHA256 & RFC 5869 HKDF-SHA256
//! - RFC 8439 ChaCha20 20-Round ARX Stream Cipher + HMAC-SHA256 Encrypt-then-MAC
//! - Time-Windowed Rotating Rendezvous Locator (`refs/drops/<slot_tag>`)

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..(i + 1) * 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Vec::with_capacity(64 + msg.len());
    for &b in &k_block {
        ipad.push(b ^ 0x36);
    }
    ipad.extend_from_slice(msg);
    let inner = sha256(&ipad);

    let mut opad = Vec::with_capacity(96);
    for &b in &k_block {
        opad.push(b ^ 0x5c);
    }
    opad.extend_from_slice(&inner);
    sha256(&opad)
}

/// RFC 5869 HKDF-Extract + HKDF-Expand producing 64 bytes (`enc_key[32] || mac_key[32]`).
pub fn hkdf_sha256_64(ikm: &[u8], salt: &[u8], info: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac_sha256(salt, ikm);
    let mut t1_in = Vec::with_capacity(info.len() + 1);
    t1_in.extend_from_slice(info);
    t1_in.push(0x01);
    let okm1 = hmac_sha256(&prk, &t1_in);

    let mut t2_in = Vec::with_capacity(32 + info.len() + 1);
    t2_in.extend_from_slice(&okm1);
    t2_in.extend_from_slice(info);
    t2_in.push(0x02);
    let okm2 = hmac_sha256(&prk, &t2_in);
    (okm1, okm2)
}

#[inline]
fn quarter_round(st: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    st[a] = st[a].wrapping_add(st[b]);
    st[d] ^= st[a];
    st[d] = st[d].rotate_left(16);

    st[c] = st[c].wrapping_add(st[d]);
    st[b] ^= st[c];
    st[b] = st[b].rotate_left(12);

    st[a] = st[a].wrapping_add(st[b]);
    st[d] ^= st[a];
    st[d] = st[d].rotate_left(8);

    st[c] = st[c].wrapping_add(st[d]);
    st[b] ^= st[c];
    st[b] = st[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..(i + 1) * 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..(i + 1) * 4].try_into().unwrap());
    }

    let mut working = state;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(state[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for (blk_idx, chunk) in input.chunks(64).enumerate() {
        let ks = chacha20_block(key, (blk_idx as u32).wrapping_add(1), nonce);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

/// Derives a rotating pseudonymous Git ref and DNS subdomain tag for a 5-minute epoch slot.
pub fn derive_rendezvous_locator(psk: &[u8], epoch_slot: u64) -> (String, String) {
    let tag = hmac_sha256(psk, &epoch_slot.to_be_bytes());
    let hex_tag: String = tag[..12].iter().map(|b| format!("{:02x}", b)).collect();
    let git_ref = format!("refs/drops/e{}/{}", epoch_slot % 1024, hex_tag);
    let dns_zone = format!("{}.drop.mesh", &hex_tag[..16]);
    (git_ref, dns_zone)
}

/// Seals plaintext into `[NONCE(12) | CIPHERTEXT(N) | HMAC_SHA256(32)]`.
pub fn seal_envelope(psk: &[u8], epoch_slot: u64, nonce: [u8; 12], plaintext: &[u8]) -> Vec<u8> {
    let (enc_key, mac_key) = hkdf_sha256_64(psk, &epoch_slot.to_be_bytes(), b"refdrop-envelope-v1");
    let ct = chacha20_xor(&enc_key, &nonce, plaintext);

    let mut mac_input = Vec::with_capacity(12 + 8 + ct.len());
    mac_input.extend_from_slice(&nonce);
    mac_input.extend_from_slice(&epoch_slot.to_be_bytes());
    mac_input.extend_from_slice(&ct);
    let tag = hmac_sha256(&mac_key, &mac_input);

    let mut frame = Vec::with_capacity(12 + ct.len() + 32);
    frame.extend_from_slice(&nonce);
    frame.extend_from_slice(&ct);
    frame.extend_from_slice(&tag);
    frame
}

/// Authenticates in constant time and decrypts `[NONCE(12) | CIPHERTEXT(N) | HMAC_SHA256(32)]`.
pub fn open_envelope(psk: &[u8], epoch_slot: u64, frame: &[u8]) -> Result<Vec<u8>, &'static str> {
    if frame.len() < 44 {
        return Err("envelope shorter than 44-byte header+tag minimum");
    }
    let nonce: [u8; 12] = frame[0..12].try_into().unwrap();
    let ct = &frame[12..frame.len() - 32];
    let got_tag = &frame[frame.len() - 32..];

    let (enc_key, mac_key) = hkdf_sha256_64(psk, &epoch_slot.to_be_bytes(), b"refdrop-envelope-v1");
    let mut mac_input = Vec::with_capacity(12 + 8 + ct.len());
    mac_input.extend_from_slice(&nonce);
    mac_input.extend_from_slice(&epoch_slot.to_be_bytes());
    mac_input.extend_from_slice(ct);
    let expected = hmac_sha256(&mac_key, &mac_input);

    let mut diff = 0u8;
    for (&a, &b) in expected.iter().zip(got_tag.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err("HMAC-SHA256 authentication failed");
    }
    Ok(chacha20_xor(&enc_key, &nonce, ct))
}
