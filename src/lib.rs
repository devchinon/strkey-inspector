//! Decodes Stellar addresses ("strkeys") step by step, to show what is inside them.
//!
//! Layout before base32: one version byte, the payload, a two-byte checksum.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Account,
    MuxedAccount,
    Contract,
    SecretSeed,
    PreAuthTx,
    HashX,
}

impl Kind {
    fn from_version(byte: u8) -> Option<Self> {
        Some(match byte {
            0x30 => Self::Account,      // G
            0x60 => Self::MuxedAccount, // M
            0x10 => Self::Contract,     // C
            0x90 => Self::SecretSeed,   // S
            0x98 => Self::PreAuthTx,    // T
            0xb8 => Self::HashX,        // X
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::MuxedAccount => "muxed account",
            Self::Contract => "contract",
            Self::SecretSeed => "SECRET SEED",
            Self::PreAuthTx => "pre-authorized transaction hash",
            Self::HashX => "hash(x) signer",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    pub kind: Kind,
    /// The 32-byte key or hash.
    pub key: [u8; 32],
    /// The number a muxed address carries, and only a muxed address.
    pub muxed_id: Option<u64>,
    pub checksum: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    BadCharacter { found: char, position: usize },
    TooShort,
    BadPadding,
    BadChecksum { written: u16, computed: u16 },
    UnknownKind(u8),
    WrongLength { expected: usize, found: usize },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadCharacter { found, position } => {
                write!(
                    f,
                    "{found:?} at position {position} is never used in an address"
                )
            }
            Self::TooShort => write!(f, "too short to be an address"),
            Self::BadPadding => write!(f, "the ending is not valid base32"),
            Self::BadChecksum { written, computed } => write!(
                f,
                "the checksum is {written:#06x} but should be {computed:#06x}, so there is a typo somewhere"
            ),
            Self::UnknownKind(byte) => write!(f, "unknown address type {byte:#04x}"),
            Self::WrongLength { expected, found } => {
                write!(f, "expected {expected} bytes of data, found {found}")
            }
        }
    }
}

impl std::error::Error for Error {}

pub fn decode(address: &str) -> Result<Decoded, Error> {
    let bytes = base32(address)?;
    let [version, payload @ .., low, high] = bytes.as_slice() else {
        return Err(Error::TooShort);
    };
    let written = u16::from_le_bytes([*low, *high]);
    let computed = crc16(&bytes[..bytes.len() - 2]);
    if written != computed {
        return Err(Error::BadChecksum { written, computed });
    }
    let kind = Kind::from_version(*version).ok_or(Error::UnknownKind(*version))?;
    let expected = if kind == Kind::MuxedAccount { 40 } else { 32 };
    let wrong = Error::WrongLength {
        expected,
        found: payload.len(),
    };
    if payload.len() != expected {
        return Err(wrong);
    }
    let (key, rest) = payload.split_first_chunk::<32>().ok_or(wrong)?;
    Ok(Decoded {
        kind,
        key: *key,
        muxed_id: rest.first_chunk::<8>().map(|id| u64::from_be_bytes(*id)),
        checksum: written,
    })
}

/// Base32 packs 5 bits into each character, so 8 characters hold 5 bytes.
fn base32(text: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let (mut buffer, mut bits) = (0u32, 0);
    for (i, c) in text.chars().enumerate() {
        let value = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => {
                return Err(Error::BadCharacter {
                    found: c,
                    position: i + 1,
                });
            }
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    // Leftover bits must be zero, or two spellings would mean the same address.
    if bits >= 5 || buffer != 0 {
        return Err(Error::BadPadding);
    }
    Ok(out)
}

/// CRC-16/XMODEM, the checksum Stellar uses.
fn crc16(data: &[u8]) -> u16 {
    data.iter().fold(0, |crc, byte| {
        (0..8).fold(crc ^ (u16::from(*byte) << 8), |crc, _| {
            if crc & 0x8000 == 0 {
                crc << 1
            } else {
                (crc << 1) ^ 0x1021
            }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test addresses from SEP-23.
    const G: &str = "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ";
    const C: &str = "CA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUWDA";
    const M: &str = "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAACJUQ";

    #[test]
    fn crc_matches_the_published_check_value() {
        assert_eq!(crc16(b"123456789"), 0x31c3);
    }

    #[test]
    fn decodes_each_kind() {
        let (g, c, m) = (decode(G).unwrap(), decode(C).unwrap(), decode(M).unwrap());
        assert_eq!(
            (g.kind, c.kind, m.kind),
            (Kind::Account, Kind::Contract, Kind::MuxedAccount)
        );
        assert_eq!(g.key[..4], [0x3f, 0x0c, 0x34, 0xbf]);
        assert!(g.key == c.key && g.key == m.key);
        assert_eq!(g.muxed_id, None);
        assert_eq!(m.muxed_id, Some(0));
        let big = "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAJLK";
        assert_eq!(
            decode(big).unwrap().muxed_id,
            Some(9_223_372_036_854_775_808)
        );
    }

    #[test]
    fn any_single_wrong_character_is_caught() {
        for i in 0..G.len() {
            for wrong in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".chars() {
                let mut typo = G.to_string();
                typo.replace_range(i..=i, &wrong.to_string());
                assert_eq!(decode(&typo).is_ok(), typo == G, "{typo}");
            }
        }
    }

    #[test]
    fn explains_what_is_wrong() {
        assert_eq!(
            decode("GA0"),
            Err(Error::BadCharacter {
                found: '0',
                position: 3
            })
        );
        assert_eq!(decode(""), Err(Error::TooShort));
        assert!(decode(&G[..55]).is_err());
        assert!(matches!(
            decode(&G.to_lowercase()),
            Err(Error::BadCharacter { .. })
        ));
    }
}
