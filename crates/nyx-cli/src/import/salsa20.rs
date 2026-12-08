#![forbid(unsafe_code)]

use zeroize::{Zeroize, ZeroizeOnDrop};

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

fn quarter(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[b] ^= x[a].wrapping_add(x[d]).rotate_left(7);
    x[c] ^= x[b].wrapping_add(x[a]).rotate_left(9);
    x[d] ^= x[c].wrapping_add(x[b]).rotate_left(13);
    x[a] ^= x[d].wrapping_add(x[c]).rotate_left(18);
}

pub(crate) fn core(input: &[u32; 16]) -> [u8; 64] {
    let mut x = *input;
    for _ in 0..10 {
        quarter(&mut x, 0, 4, 8, 12);
        quarter(&mut x, 5, 9, 13, 1);
        quarter(&mut x, 10, 14, 2, 6);
        quarter(&mut x, 15, 3, 7, 11);
        quarter(&mut x, 0, 1, 2, 3);
        quarter(&mut x, 5, 6, 7, 4);
        quarter(&mut x, 10, 11, 8, 9);
        quarter(&mut x, 15, 12, 13, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&x[i].wrapping_add(input[i]).to_le_bytes());
    }
    x.zeroize();
    out
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct Salsa20 {
    state: [u32; 16],
    block: [u8; 64],
    pos: usize,
}

impl Salsa20 {
    pub(crate) fn new(key: &[u8; 32], nonce: &[u8; 8]) -> Self {
        let w = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let mut state = [0u32; 16];
        state[0] = SIGMA[0];
        for i in 0..4 {
            state[1 + i] = w(&key[i * 4..]);
            state[11 + i] = w(&key[16 + i * 4..]);
        }
        state[5] = SIGMA[1];
        state[6] = w(&nonce[0..]);
        state[7] = w(&nonce[4..]);
        state[10] = SIGMA[2];
        state[15] = SIGMA[3];
        Self {
            state,
            block: [0; 64],
            pos: 64,
        }
    }

    fn refill(&mut self) {
        self.block = core(&self.state);
        self.state[8] = self.state[8].wrapping_add(1);
        if self.state[8] == 0 {
            self.state[9] = self.state[9].wrapping_add(1);
        }
        self.pos = 0;
    }

    pub(crate) fn apply_keystream(&mut self, data: &mut [u8]) {
        for b in data {
            if self.pos == 64 {
                self.refill();
            }
            *b ^= self.block[self.pos];
            self.pos += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_hash_example() {
        let input: [u8; 64] = [
            211, 159, 13, 115, 76, 55, 82, 183, 3, 117, 222, 37, 191, 187, 234, 136, 49, 237, 179, 48, 1, 106, 178,
            219, 175, 199, 166, 48, 86, 16, 179, 207, 31, 240, 32, 63, 15, 83, 93, 161, 116, 147, 48, 113, 238, 55,
            204, 36, 79, 201, 235, 79, 3, 81, 156, 47, 203, 26, 244, 243, 88, 118, 104, 54,
        ];
        let expected: [u8; 64] = [
            109, 42, 178, 168, 156, 240, 248, 238, 168, 196, 190, 203, 26, 110, 170, 154, 29, 29, 150, 26, 150, 30,
            235, 249, 190, 163, 251, 48, 69, 144, 51, 57, 118, 40, 152, 157, 180, 57, 27, 94, 107, 42, 236, 35, 27,
            111, 114, 114, 219, 236, 232, 135, 111, 155, 110, 18, 24, 232, 95, 158, 179, 19, 48, 202,
        ];
        let mut words = [0u32; 16];
        for i in 0..16 {
            words[i] = u32::from_le_bytes(input[i * 4..i * 4 + 4].try_into().unwrap());
        }
        assert_eq!(core(&words), expected);
    }

    #[test]
    fn ecrypt_set1_vector0() {
        let mut key = [0u8; 32];
        key[0] = 0x80;
        let mut s = Salsa20::new(&key, &[0; 8]);
        let mut buf = [0u8; 64];
        s.apply_keystream(&mut buf);
        assert_eq!(
            hex::encode(buf).to_uppercase(),
            "E3BE8FDD8BECA2E3EA8EF9475B29A6E7003951E1097A5C38D23B7A5FAD9F6844\
             B22C97559E2723C7CBBD3FE4FC8D9A0744652A83E72A9C461876AF4D7EF1A117"
        );
    }

    #[test]
    fn keystream_is_continuous_across_calls() {
        let key = [7u8; 32];
        let nonce = [9u8; 8];
        let mut whole = vec![0u8; 300];
        Salsa20::new(&key, &nonce).apply_keystream(&mut whole);
        let mut parts = vec![0u8; 300];
        let mut s = Salsa20::new(&key, &nonce);
        for chunk in parts.chunks_mut(7) {
            s.apply_keystream(chunk);
        }
        assert_eq!(whole, parts);
    }
}
