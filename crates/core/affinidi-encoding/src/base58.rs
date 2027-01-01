//! base58btc for long strings.
//!
//! bs58 works on single bytes. A post-quantum key or signature has thousands of
//! characters, so this one takes ten characters and eight bytes at a time.

use zeroize::Zeroizing;

use crate::EncodingError;

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Each ASCII character's digit, 255 for one that is none.
const DIGITS: [u8; 128] = {
    let mut digits = [255; 128];
    let mut i = 0;
    while i < ALPHABET.len() {
        digits[ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    digits
};

/// As many digits as a `u64` holds: 58^10 is below 2^64, 58^11 is not.
const CHUNK: usize = 10;

/// The longest text left to bs58.
const SHORT: usize = 200;

/// Decode base58btc without its multibase header. The caller limits the length.
pub(crate) fn decode(text: &str) -> Result<Vec<u8>, EncodingError> {
    if text.len() <= SHORT {
        return bs58::decode(text)
            .into_vec()
            .map_err(|e| EncodingError::InvalidBase58(e.to_string()));
    }
    decode_long(text)
}

fn decode_long(text: &str) -> Result<Vec<u8>, EncodingError> {
    let mut digits = Zeroizing::new(Vec::with_capacity(text.len()));
    for (index, character) in text.char_indices() {
        match DIGITS.get(character as usize) {
            Some(&digit) if digit != 255 => digits.push(digit),
            // The words of bs58.
            None => {
                return Err(EncodingError::InvalidBase58(format!(
                    "provided string contained non-ascii character starting at byte {index}"
                )));
            }
            Some(_) => {
                return Err(EncodingError::InvalidBase58(format!(
                    "provided string contained invalid character {character:?} at byte {index}"
                )));
            }
        }
    }
    // Each leading "1" is a zero byte.
    let zeros = digits.iter().take_while(|digit| **digit == 0).count();
    let digits = &digits[zeros..];

    // The number, its lowest limb first. Its room is reserved, so that no copy
    // of it is left behind.
    let mut limbs = Zeroizing::new(Vec::<u64>::with_capacity(digits.len() / CHUNK + 1));
    let (first, rest) = digits.split_at(digits.len() % CHUNK);
    for chunk in std::iter::once(first).chain(rest.chunks(CHUNK)) {
        let scale = 58u64.pow(chunk.len() as u32);
        let mut carry = chunk
            .iter()
            .fold(0, |value, digit| value * 58 + u64::from(*digit));
        for limb in limbs.iter_mut() {
            // At most (2^64 - 1) * 58^10 + 2^64 - 1, far below 2^128.
            let wide = u128::from(*limb) * u128::from(scale) + u128::from(carry);
            *limb = wide as u64;
            carry = (wide >> 64) as u64;
        }
        if carry != 0 {
            limbs.push(carry);
        }
    }

    let mut bytes = Vec::with_capacity(zeros + limbs.len() * 8);
    bytes.resize(zeros, 0);
    let mut number = limbs.iter().rev();
    if let Some(highest) = number.next() {
        let highest = highest.to_be_bytes();
        let unused = highest.iter().take_while(|byte| **byte == 0).count();
        bytes.extend_from_slice(&highest[unused..]);
    }
    for limb in number {
        bytes.extend_from_slice(&limb.to_be_bytes());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Numbers without a pattern, the same in each run.
    fn random(state: &mut u64) -> u8 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        (*state >> 32) as u8
    }

    #[test]
    fn decodes_what_bs58_encodes() {
        let mut state = 0x9e37_79b9_7f4a_7c15;
        for len in (0..600).chain([1184, 1568, 2592, 2594, 4627, 6000, 7856, 11_990]) {
            for zeros in [0, 1, 9] {
                let mut bytes: Vec<u8> = (0..len).map(|_| random(&mut state)).collect();
                for byte in bytes.iter_mut().take(zeros) {
                    *byte = 0;
                }
                let text = bs58::encode(&bytes).into_string();
                assert_eq!(decode_long(&text).unwrap(), bytes, "{len} bytes");
                assert_eq!(decode(&text).unwrap(), bytes, "{len} bytes");
            }
        }
    }

    #[test]
    fn decodes_any_text_as_bs58_does() {
        let mut state = 0x1234_5678_9abc_def1;
        for len in 0..400 {
            for edge in [None, Some('1'), Some('z')] {
                let text: String = (0..len)
                    .map(|_| match edge {
                        Some(character) => character,
                        None => ALPHABET[random(&mut state) as usize % 58] as char,
                    })
                    .collect();
                let expected = bs58::decode(&text).into_vec().unwrap();
                assert_eq!(decode_long(&text).unwrap(), expected, "{text}");
            }
        }
    }

    /// The same bytes, or the same error at the same place, whichever of the two
    /// decoders reads it.
    fn same_as_bs58(text: &str) {
        let expected = bs58::decode(text).into_vec().map_err(|e| e.to_string());
        for decoded in [decode(text), decode_long(text)] {
            let decoded = decoded.map_err(|e| match e {
                EncodingError::InvalidBase58(message) => message,
                other => panic!("{other}"),
            });
            assert_eq!(decoded, expected, "{text}");
        }
    }

    #[test]
    fn both_decoders_agree_where_one_takes_over() {
        let mut state = 0x0dd0_1234_5678_9abc;
        for len in [0, 1, SHORT - 1, SHORT, SHORT + 1] {
            for zeros in [0, 1, 11, len] {
                let text: String = (0..len)
                    .map(|i| match i < zeros {
                        true => '1',
                        false => ALPHABET[random(&mut state) as usize % 58] as char,
                    })
                    .collect();
                same_as_bs58(&text);
            }
        }
    }

    #[test]
    fn refuses_other_characters_as_bs58_does() {
        for len in [SHORT - 1, SHORT, SHORT + 1, 1000] {
            for character in [
                '0', 'O', 'I', 'l', ' ', '\0', '\u{7f}', '\u{80}', 'é', '€', '😀',
            ] {
                for at in [0, 1, 9, 10, 11, len / 2, len - 1] {
                    let mut text = "z".repeat(len - 1);
                    text.insert(at, character);
                    same_as_bs58(&text);
                    // The first of two is named.
                    same_as_bs58(&(text + "0é"));
                }
            }
        }
    }

    /// Lengths up to the most that `decode_base58btc` accepts.
    #[test]
    fn decodes_long_texts_of_any_length() {
        let mut state = 0x5eed_0000_0000_0001;
        let longest = crate::multibase::MAX_BASE58BTC_LEN - 1;
        let lens = (0..8).map(|_| {
            let wide = usize::from(random(&mut state)) << 8 | usize::from(random(&mut state));
            wide % longest
        });
        for len in lens.collect::<Vec<_>>().into_iter().chain([longest]) {
            let text: String = (0..len)
                .map(|_| ALPHABET[random(&mut state) as usize % 58] as char)
                .collect();
            same_as_bs58(&text);
            let bytes = decode(&text).unwrap();
            assert_eq!(bs58::encode(bytes).into_string(), text);
        }
    }
}
