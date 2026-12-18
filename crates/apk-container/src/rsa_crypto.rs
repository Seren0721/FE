//! Pure-Rust arbitrary-precision RSA cryptography, PEM/DER codecs, local debug X.509 v3
//! certificate generator, and PKCS#7 SignedData builder.
//!
//! Zero external OpenSSL / ring / RustCrypto crate dependencies — enables full offline
//! `apksigner verify` cryptographic signature checks (RSASSA-PKCS1-v1_5 & RSASSA-PSS) and
//! real APK v1 + v2 signing without JDK or Android build-tools.

use crate::ContainerError;
use sha2::{Digest, Sha256, Sha512};
use std::cmp::Ordering;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaHashAlg {
    Sha256,
    Sha512,
}

// ============================= Pure-Rust BigUint =============================

/// Little-endian base-2^32 unsigned big integer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BigUint {
    limbs: Vec<u32>,
}

impl BigUint {
    pub fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    pub fn one() -> Self {
        Self { limbs: vec![1] }
    }

    pub fn from_u64(v: u64) -> Self {
        if v == 0 {
            return Self::zero();
        }
        let lo = v as u32;
        let hi = (v >> 32) as u32;
        if hi == 0 {
            Self { limbs: vec![lo] }
        } else {
            Self {
                limbs: vec![lo, hi],
            }
        }
    }

    pub fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut s = bytes;
        while let Some(&0) = s.first() {
            s = &s[1..];
        }
        if s.is_empty() {
            return Self::zero();
        }
        let mut limbs = Vec::with_capacity(s.len().div_ceil(4));
        let mut i = s.len();
        while i > 0 {
            let start = i.saturating_sub(4);
            let mut val = 0u32;
            for &b in &s[start..i] {
                val = (val << 8) | (b as u32);
            }
            limbs.push(val);
            i = start;
        }
        let mut n = Self { limbs };
        n.trim();
        n
    }

    pub fn to_be_bytes(&self) -> Vec<u8> {
        if self.is_zero() {
            return vec![0];
        }
        let mut out = Vec::with_capacity(self.limbs.len() * 4);
        for &limb in self.limbs.iter().rev() {
            out.extend_from_slice(&limb.to_be_bytes());
        }
        let first_nz = out.iter().position(|&b| b != 0).unwrap_or(out.len() - 1);
        out[first_nz..].to_vec()
    }

    pub fn to_be_bytes_padded(&self, len: usize) -> Option<Vec<u8>> {
        let raw = self.to_be_bytes();
        if raw.len() > len {
            if raw.len() == len + 1 && raw[0] == 0 {
                return Some(raw[1..].to_vec());
            }
            return None;
        }
        let mut out = vec![0u8; len];
        out[len - raw.len()..].copy_from_slice(&raw);
        Some(out)
    }

    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    pub fn is_one(&self) -> bool {
        self.limbs.len() == 1 && self.limbs[0] == 1
    }

    pub fn is_odd(&self) -> bool {
        self.limbs.first().is_some_and(|&x| (x & 1) == 1)
    }

    pub fn bit_len(&self) -> usize {
        let Some(&top) = self.limbs.last() else {
            return 0;
        };
        (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize)
    }

    pub fn get_bit(&self, bit: usize) -> bool {
        let limb_idx = bit / 32;
        if limb_idx >= self.limbs.len() {
            return false;
        }
        ((self.limbs[limb_idx] >> (bit % 32)) & 1) != 0
    }

    pub fn set_bit(&mut self, bit: usize) {
        let limb_idx = bit / 32;
        if limb_idx >= self.limbs.len() {
            self.limbs.resize(limb_idx + 1, 0);
        }
        self.limbs[limb_idx] |= 1u32 << (bit % 32);
    }

    pub fn add(&self, other: &Self) -> Self {
        let n = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(n + 1);
        let mut carry = 0u64;
        for i in 0..n {
            let a = self.limbs.get(i).copied().unwrap_or(0) as u64;
            let b = other.limbs.get(i).copied().unwrap_or(0) as u64;
            let sum = a + b + carry;
            out.push(sum as u32);
            carry = sum >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        let mut r = Self { limbs: out };
        r.trim();
        r
    }

    pub fn sub(&self, other: &Self) -> Option<Self> {
        if self < other {
            return None;
        }
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0i64;
        for (i, &limb) in self.limbs.iter().enumerate() {
            let a = limb as i64;
            let b = other.limbs.get(i).copied().unwrap_or(0) as i64;
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(diff as u32);
        }
        let mut r = Self { limbs: out };
        r.trim();
        Some(r)
    }

    pub fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u32; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let a = a as u64;
            let mut carry = 0u64;
            for (j, &b) in other.limbs.iter().enumerate() {
                let prod = a * (b as u64) + (out[i + j] as u64) + carry;
                out[i + j] = prod as u32;
                carry = prod >> 32;
            }
            out[i + other.limbs.len()] = carry as u32;
        }
        let mut r = Self { limbs: out };
        r.trim();
        r
    }

    fn shl1(&mut self) {
        let mut carry = 0u32;
        for limb in &mut self.limbs {
            let next_carry = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
    }

    pub fn shr_bits(&self, bits: usize) -> Self {
        if bits == 0 {
            return self.clone();
        }
        let limb_shift = bits / 32;
        let bit_shift = bits % 32;
        if limb_shift >= self.limbs.len() {
            return Self::zero();
        }
        let mut out = Vec::with_capacity(self.limbs.len() - limb_shift);
        for i in limb_shift..self.limbs.len() {
            let mut v = self.limbs[i] >> bit_shift;
            if bit_shift > 0 && i + 1 < self.limbs.len() {
                v |= self.limbs[i + 1] << (32 - bit_shift);
            }
            out.push(v);
        }
        let mut r = Self { limbs: out };
        r.trim();
        r
    }

    pub fn shl_limbs(&self, count: usize) -> Self {
        if self.is_zero() || count == 0 {
            return self.clone();
        }
        let mut limbs = vec![0u32; count + self.limbs.len()];
        limbs[count..].copy_from_slice(&self.limbs);
        Self { limbs }
    }

    pub fn rem_u32(&self, d: u32) -> u32 {
        let d64 = d as u64;
        let mut rem = 0u64;
        for &limb in self.limbs.iter().rev() {
            rem = ((rem << 32) | (limb as u64)) % d64;
        }
        rem as u32
    }

    pub fn div_rem(&self, divisor: &Self) -> (Self, Self) {
        assert!(!divisor.is_zero(), "division by zero");
        if self < divisor {
            return (Self::zero(), self.clone());
        }
        if divisor.is_one() {
            return (self.clone(), Self::zero());
        }
        let mut q = Self::zero();
        let mut r = Self::zero();
        for bit in (0..self.bit_len()).rev() {
            r.shl1();
            if self.get_bit(bit) {
                if r.limbs.is_empty() {
                    r.limbs.push(1);
                } else {
                    r.limbs[0] |= 1;
                }
            }
            if &r >= divisor {
                r = r.sub(divisor).unwrap();
                q.set_bit(bit);
            }
        }
        q.trim();
        r.trim();
        (q, r)
    }

    pub fn rem(&self, m: &Self) -> Self {
        self.div_rem(m).1
    }

    /// Fast modular exponentiation `base^exp mod modulus`.
    /// Uses Montgomery multiplication (CIOS) whenever `modulus` is odd (all RSA moduli & primes).
    pub fn modpow(&self, exp: &Self, modulus: &Self) -> Self {
        if modulus.is_one() {
            return Self::zero();
        }
        if exp.is_zero() {
            return Self::one();
        }
        if modulus.is_odd() {
            return self.mont_modpow(exp, modulus);
        }
        // Fallback binary square-and-multiply for even moduli
        let mut base = self.rem(modulus);
        let mut res = Self::one();
        for bit in 0..exp.bit_len() {
            if exp.get_bit(bit) {
                res = res.mul(&base).rem(modulus);
            }
            base = base.mul(&base).rem(modulus);
        }
        res
    }

    /// Montgomery CIOS modular exponentiation for odd moduli `m`.
    fn mont_modpow(&self, exp: &Self, m: &Self) -> Self {
        let k = m.limbs.len();
        let n0_inv = mont_inv_u32(m.limbs[0]);

        // R = 2^(32*k), R2 = R^2 mod m
        let mut r2 = Self::one().shl_limbs(k * 2);
        r2 = r2.rem(m);

        let a_red = self.rem(m);
        let mut base = mont_mul(&a_red.limbs, &r2.limbs, &m.limbs, n0_inv, k);
        let one_limbs = [1u32];
        let mut acc = mont_mul(&one_limbs, &r2.limbs, &m.limbs, n0_inv, k);

        for bit in 0..exp.bit_len() {
            if exp.get_bit(bit) {
                acc = mont_mul(&acc, &base, &m.limbs, n0_inv, k);
            }
            base = mont_mul(&base, &base, &m.limbs, n0_inv, k);
        }

        let res_limbs = mont_mul(&acc, &one_limbs, &m.limbs, n0_inv, k);
        let mut res = Self { limbs: res_limbs };
        res.trim();
        res
    }

    pub fn gcd(a: &Self, b: &Self) -> Self {
        let mut x = a.clone();
        let mut y = b.clone();
        while !y.is_zero() {
            let r = x.rem(&y);
            x = y;
            y = r;
        }
        x
    }

    /// Modular multiplicative inverse `a^{-1} mod m` via Extended Euclidean Algorithm.
    pub fn modinv(&self, m: &Self) -> Option<Self> {
        if m.is_zero() || m.is_one() {
            return None;
        }
        let mut r_prev = m.clone();
        let mut r_curr = self.rem(m);
        let mut t_prev = Self::zero();
        let mut t_curr = Self::one();
        let mut t_prev_neg = false;
        let mut t_curr_neg = false;

        while !r_curr.is_zero() {
            let (q, r_next) = r_prev.div_rem(&r_curr);
            let qt = q.mul(&t_curr);
            // t_next = t_prev - q * t_curr (tracked with sign flags)
            let (t_next, t_next_neg) = signed_sub(t_prev, t_prev_neg, qt, t_curr_neg);

            r_prev = r_curr;
            r_curr = r_next;
            t_prev = t_curr;
            t_prev_neg = t_curr_neg;
            t_curr = t_next;
            t_curr_neg = t_next_neg;
        }

        if !r_prev.is_one() {
            return None;
        }
        let t_mod = t_prev.rem(m);
        if t_prev_neg && !t_mod.is_zero() {
            m.sub(&t_mod)
        } else {
            Some(t_mod)
        }
    }
}

fn signed_sub(a: BigUint, a_neg: bool, b: BigUint, b_neg: bool) -> (BigUint, bool) {
    // Computes (a) - (b) where signs are a_neg and b_neg.
    // Equivalent to signed_add(a, a_neg, b, !b_neg).
    let b_eff_neg = !b_neg;
    if a_neg == b_eff_neg {
        (a.add(&b), a_neg)
    } else if a >= b {
        let diff = a.sub(&b).unwrap();
        let neg = if diff.is_zero() { false } else { a_neg };
        (diff, neg)
    } else {
        let diff = b.sub(&a).unwrap();
        let neg = if diff.is_zero() { false } else { b_eff_neg };
        (diff, neg)
    }
}

/// Computes `-m0^{-1} mod 2^32` using Newton-Raphson iteration (requires odd `m0`).
fn mont_inv_u32(m0: u32) -> u32 {
    let mut inv = 1u32;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(m0.wrapping_mul(inv)));
    }
    inv.wrapping_neg()
}

/// Coarsely Integrated Operand Scanning (CIOS) Montgomery multiplication: `a * b * R^{-1} mod m`.
fn mont_mul(a: &[u32], b: &[u32], m: &[u32], n0_inv: u32, k: usize) -> Vec<u32> {
    let mut t = vec![0u32; k + 2];
    for i in 0..k {
        let ai = a.get(i).copied().unwrap_or(0) as u64;
        let mut carry = 0u64;
        for (j, tj) in t.iter_mut().enumerate().take(k) {
            let bj = b.get(j).copied().unwrap_or(0) as u64;
            let prod = (*tj as u64) + ai * bj + carry;
            *tj = prod as u32;
            carry = prod >> 32;
        }
        let sum = (t[k] as u64) + carry;
        t[k] = sum as u32;
        t[k + 1] = (sum >> 32) as u32;

        let u = t[0].wrapping_mul(n0_inv) as u64;
        let mut carry2 = ((t[0] as u64) + u * (m[0] as u64)) >> 32;
        for j in 1..k {
            let prod = (t[j] as u64) + u * (m[j] as u64) + carry2;
            t[j - 1] = prod as u32;
            carry2 = prod >> 32;
        }
        let sum2 = (t[k] as u64) + carry2;
        t[k - 1] = sum2 as u32;
        t[k] = t[k + 1].wrapping_add((sum2 >> 32) as u32);
        t[k + 1] = 0;
    }

    // Final conditional subtraction if t >= m
    let mut ge = t[k] > 0;
    if !ge {
        ge = true;
        for i in (0..k).rev() {
            if t[i] != m[i] {
                ge = t[i] > m[i];
                break;
            }
        }
    }
    if ge {
        let mut borrow = 0i64;
        for i in 0..k {
            let diff = (t[i] as i64) - (m[i] as i64) - borrow;
            if diff < 0 {
                t[i] = (diff + (1i64 << 32)) as u32;
                borrow = 1;
            } else {
                t[i] = diff as u32;
                borrow = 0;
            }
        }
    }
    t.truncate(k);
    t
}

impl Ord for BigUint {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.limbs.len().cmp(&other.limbs.len()) {
            Ordering::Equal => {
                for i in (0..self.limbs.len()).rev() {
                    match self.limbs[i].cmp(&other.limbs[i]) {
                        Ordering::Equal => continue,
                        non_eq => return non_eq,
                    }
                }
                Ordering::Equal
            }
            non_eq => non_eq,
        }
    }
}

impl PartialOrd for BigUint {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

// ============================= RSA Verification =============================

/// DigestInfo DER prefix for SHA-256 (RFC 8017 Section 9.2).
const SHA256_DIGEST_INFO_PREFIX: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// DigestInfo DER prefix for SHA-512 (RFC 8017 Section 9.2).
const SHA512_DIGEST_INFO_PREFIX: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

fn hash_message(message: &[u8], alg: RsaHashAlg) -> Vec<u8> {
    match alg {
        RsaHashAlg::Sha256 => Sha256::digest(message).to_vec(),
        RsaHashAlg::Sha512 => Sha512::digest(message).to_vec(),
    }
}

fn emsa_pkcs1_v15_encode(digest: &[u8], alg: RsaHashAlg, em_len: usize) -> Option<Vec<u8>> {
    let prefix = match alg {
        RsaHashAlg::Sha256 => SHA256_DIGEST_INFO_PREFIX,
        RsaHashAlg::Sha512 => SHA512_DIGEST_INFO_PREFIX,
    };
    let t_len = prefix.len() + digest.len();
    if em_len < t_len + 11 {
        return None;
    }
    let ps_len = em_len - t_len - 3;
    let mut em = Vec::with_capacity(em_len);
    em.push(0x00);
    em.push(0x01);
    em.resize(2 + ps_len, 0xff);
    em.push(0x00);
    em.extend_from_slice(prefix);
    em.extend_from_slice(digest);
    Some(em)
}

/// Verifies an RSASSA-PKCS1-v1_5 signature over `message` against RSA public key `(n_be, e_be)`.
pub fn verify_rsa_pkcs1v15(
    n_be: &[u8],
    e_be: &[u8],
    sig_be: &[u8],
    message: &[u8],
    alg: RsaHashAlg,
) -> bool {
    let n = BigUint::from_be_bytes(n_be);
    let e = BigUint::from_be_bytes(e_be);
    if n.bit_len() < 512 || e.is_zero() || !n.is_odd() {
        return false;
    }
    let k_bytes = n.bit_len().div_ceil(8);
    let sig = BigUint::from_be_bytes(sig_be);
    if sig >= n {
        return false;
    }
    let digest = hash_message(message, alg);
    let Some(expected_em) = emsa_pkcs1_v15_encode(&digest, alg, k_bytes) else {
        return false;
    };
    let m = sig.modpow(&e, &n);
    let Some(actual_em) = m.to_be_bytes_padded(k_bytes) else {
        return false;
    };
    constant_time_eq(&actual_em, &expected_em)
}

/// Verifies an RSASSA-PSS signature (Android APK Signature Scheme v2/v3 `0x0101` / `0x0102`,
/// where salt length equals hash length and MGF1 uses the same hash).
pub fn verify_rsa_pss(
    n_be: &[u8],
    e_be: &[u8],
    sig_be: &[u8],
    message: &[u8],
    alg: RsaHashAlg,
) -> bool {
    let n = BigUint::from_be_bytes(n_be);
    let e = BigUint::from_be_bytes(e_be);
    if n.bit_len() < 512 || e.is_zero() || !n.is_odd() {
        return false;
    }
    let em_bits = n.bit_len() - 1;
    let em_len = em_bits.div_ceil(8);
    let sig = BigUint::from_be_bytes(sig_be);
    if sig >= n {
        return false;
    }
    let m = sig.modpow(&e, &n);
    let Some(em) = m.to_be_bytes_padded(em_len) else {
        return false;
    };

    let m_hash = hash_message(message, alg);
    let h_len = m_hash.len();
    let s_len = h_len; // Android v2/v3 PSS uses saltLen == hashLen (32 or 64)
    if em_len < h_len + s_len + 2 || em[em_len - 1] != 0xbc {
        return false;
    }

    let db_len = em_len - h_len - 1;
    let masked_db = &em[..db_len];
    let h = &em[db_len..db_len + h_len];

    // Check top unused bits of maskedDB are zero
    let top_unused_bits = 8 * em_len - em_bits;
    if top_unused_bits > 0 && (masked_db[0] & (0xffu8 << (8 - top_unused_bits))) != 0 {
        return false;
    }

    let db_mask = mgf1(h, db_len, alg);
    let mut db = vec![0u8; db_len];
    for i in 0..db_len {
        db[i] = masked_db[i] ^ db_mask[i];
    }
    if top_unused_bits > 0 {
        db[0] &= 0xffu8 >> top_unused_bits;
    }

    let ps_len = db_len - s_len - 1;
    if db[..ps_len].iter().any(|&b| b != 0) || db[ps_len] != 0x01 {
        return false;
    }
    let salt = &db[db_len - s_len..];

    let mut m_prime = Vec::with_capacity(8 + h_len + s_len);
    m_prime.extend_from_slice(&[0u8; 8]);
    m_prime.extend_from_slice(&m_hash);
    m_prime.extend_from_slice(salt);
    let h_prime = hash_message(&m_prime, alg);
    constant_time_eq(h, &h_prime)
}

fn mgf1(seed: &[u8], out_len: usize, alg: RsaHashAlg) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + 64);
    let mut counter = 0u32;
    let mut buf = Vec::with_capacity(seed.len() + 4);
    while out.len() < out_len {
        buf.clear();
        buf.extend_from_slice(seed);
        buf.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&hash_message(&buf, alg));
        counter += 1;
    }
    out.truncate(out_len);
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ============================= RSA Keypair & Signing =============================

/// Pure-Rust RSA private key with CRT acceleration parameters.
#[derive(Debug, Clone)]
pub struct RsaPrivateKey {
    pub n: BigUint,
    pub e: BigUint,
    pub d: BigUint,
    pub p: BigUint,
    pub q: BigUint,
    pub dp: BigUint,
    pub dq: BigUint,
    pub qinv: BigUint,
}

impl RsaPrivateKey {
    /// Generates a fresh RSA keypair (e.g. 2048-bit) using OS CSPRNG
    /// (`/dev/urandom` on Unix, `BCryptGenRandom` on Windows).
    pub fn generate(bits: usize) -> Result<Self, ContainerError> {
        if bits < 512 || !bits.is_multiple_of(2) {
            return Err(ContainerError::InvalidArchive(format!(
                "invalid RSA key size {bits} (must be even and >= 512)"
            )));
        }
        let half = bits / 2;
        let e = BigUint::from_u64(65537);
        let one = BigUint::one();

        loop {
            let p = generate_prime(half)?;
            let q = generate_prime(half)?;
            if p == q {
                continue;
            }
            let (p, q) = if p > q { (p, q) } else { (q, p) };
            let n = p.mul(&q);
            if n.bit_len() != bits {
                continue;
            }
            let p1 = p.sub(&one).unwrap();
            let q1 = q.sub(&one).unwrap();
            if !BigUint::gcd(&e, &p1).is_one() || !BigUint::gcd(&e, &q1).is_one() {
                continue;
            }
            let phi = p1.mul(&q1);
            let Some(d) = e.modinv(&phi) else {
                continue;
            };
            let dp = d.rem(&p1);
            let dq = d.rem(&q1);
            let Some(qinv) = q.modinv(&p) else {
                continue;
            };
            return Ok(Self {
                n,
                e,
                d,
                p,
                q,
                dp,
                dq,
                qinv,
            });
        }
    }

    /// Signs `message` with RSASSA-PKCS1-v1_5 using CRT exponentiation (~4x faster than raw `d`).
    pub fn sign_pkcs1v15(
        &self,
        message: &[u8],
        alg: RsaHashAlg,
    ) -> Result<Vec<u8>, ContainerError> {
        let k_bytes = self.n.bit_len().div_ceil(8);
        let digest = hash_message(message, alg);
        let em = emsa_pkcs1_v15_encode(&digest, alg, k_bytes).ok_or_else(|| {
            ContainerError::InvalidArchive("RSA modulus too small for signature padding".into())
        })?;
        let m = BigUint::from_be_bytes(&em);

        // CRT: m1 = m^dp mod p, m2 = m^dq mod q, h = qinv * (m1 - m2) mod p, s = m2 + h * q
        let m1 = m.modpow(&self.dp, &self.p);
        let m2 = m.modpow(&self.dq, &self.q);
        let m2_mod_p = m2.rem(&self.p);
        let diff = if m1 >= m2_mod_p {
            m1.sub(&m2_mod_p).unwrap()
        } else {
            m1.add(&self.p).sub(&m2_mod_p).unwrap()
        };
        let h = self.qinv.mul(&diff).rem(&self.p);
        let s = m2.add(&h.mul(&self.q));

        s.to_be_bytes_padded(k_bytes).ok_or_else(|| {
            ContainerError::InvalidArchive("RSA signature serialization overflow".into())
        })
    }

    /// Encodes the RSA public key as X.509 `SubjectPublicKeyInfo` DER (used in certs & APK v2/v3).
    pub fn public_key_spki_der(&self) -> Vec<u8> {
        let mut rsa_pub = Vec::new();
        rsa_pub.extend_from_slice(&der_integer_unsigned(&self.n.to_be_bytes()));
        rsa_pub.extend_from_slice(&der_integer_unsigned(&self.e.to_be_bytes()));
        let rsa_pub_seq = der_wrap(0x30, &rsa_pub);

        let mut spki = Vec::new();
        // AlgorithmIdentifier: rsaEncryption (1.2.840.113549.1.1.1) + NULL
        spki.extend_from_slice(&der_rsa_encryption_alg_id());
        spki.extend_from_slice(&der_bit_string(&rsa_pub_seq));
        der_wrap(0x30, &spki)
    }

    /// Encodes the private key as PKCS#1 `RSAPrivateKey` DER (`-----BEGIN RSA PRIVATE KEY-----`).
    pub fn to_pkcs1_der(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&der_integer_unsigned(&[0])); // version = 0
        body.extend_from_slice(&der_integer_unsigned(&self.n.to_be_bytes()));
        body.extend_from_slice(&der_integer_unsigned(&self.e.to_be_bytes()));
        body.extend_from_slice(&der_integer_unsigned(&self.d.to_be_bytes()));
        body.extend_from_slice(&der_integer_unsigned(&self.p.to_be_bytes()));
        body.extend_from_slice(&der_integer_unsigned(&self.q.to_be_bytes()));
        body.extend_from_slice(&der_integer_unsigned(&self.dp.to_be_bytes()));
        body.extend_from_slice(&der_integer_unsigned(&self.dq.to_be_bytes()));
        body.extend_from_slice(&der_integer_unsigned(&self.qinv.to_be_bytes()));
        der_wrap(0x30, &body)
    }

    pub fn to_pkcs1_pem(&self) -> String {
        encode_pem("RSA PRIVATE KEY", &self.to_pkcs1_der())
    }

    /// Encodes the private key as unencrypted PKCS#8 `PrivateKeyInfo` DER.
    pub fn to_pkcs8_der(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&der_integer_unsigned(&[0])); // version = 0
        body.extend_from_slice(&der_rsa_encryption_alg_id());
        body.extend_from_slice(&der_wrap(0x04, &self.to_pkcs1_der()));
        der_wrap(0x30, &body)
    }

    /// Parses either PKCS#1 (`BEGIN RSA PRIVATE KEY`) or unencrypted PKCS#8 (`BEGIN PRIVATE KEY`) PEM.
    pub fn from_pem(pem: &str) -> Result<Self, ContainerError> {
        let der = decode_pem_first_block(pem)
            .ok_or_else(|| ContainerError::InvalidArchive("invalid PEM private key".into()))?;
        Self::from_der(&der)
    }

    pub fn from_der(der: &[u8]) -> Result<Self, ContainerError> {
        let seq = read_der_tlv(der).filter(|t| t.tag == 0x30).ok_or_else(|| {
            ContainerError::InvalidArchive("expected ASN.1 SEQUENCE for key".into())
        })?;
        let ver = read_der_tlv(seq.content)
            .ok_or_else(|| ContainerError::InvalidArchive("truncated key version".into()))?;
        let next = read_der_tlv(ver.rest)
            .ok_or_else(|| ContainerError::InvalidArchive("truncated key body".into()))?;

        // PKCS#8 PrivateKeyInfo has AlgorithmIdentifier SEQUENCE after version, followed by OCTET STRING
        if next.tag == 0x30 {
            let oct = read_der_tlv(next.rest)
                .filter(|t| t.tag == 0x04)
                .ok_or_else(|| {
                    ContainerError::InvalidArchive("missing PKCS#8 privateKey OCTET STRING".into())
                })?;
            return Self::parse_pkcs1_sequence(oct.content);
        }
        Self::parse_pkcs1_sequence(der)
    }

    fn parse_pkcs1_sequence(der: &[u8]) -> Result<Self, ContainerError> {
        let seq = read_der_tlv(der)
            .filter(|t| t.tag == 0x30)
            .ok_or_else(|| ContainerError::InvalidArchive("invalid PKCS#1 RSAPrivateKey".into()))?;
        let mut cur = seq.content;
        let mut ints: Vec<BigUint> = Vec::with_capacity(9);
        for _ in 0..9 {
            let item = read_der_tlv(cur).filter(|t| t.tag == 0x02).ok_or_else(|| {
                ContainerError::InvalidArchive("truncated PKCS#1 RSAPrivateKey integer".into())
            })?;
            ints.push(BigUint::from_be_bytes(item.content));
            cur = item.rest;
        }
        Ok(Self {
            n: ints[1].clone(),
            e: ints[2].clone(),
            d: ints[3].clone(),
            p: ints[4].clone(),
            q: ints[5].clone(),
            dp: ints[6].clone(),
            dq: ints[7].clone(),
            qinv: ints[8].clone(),
        })
    }

    /// Generates a self-signed X.509 v3 DER certificate signed with `sha256WithRSAEncryption`.
    pub fn build_self_signed_x509_der(&self, common_name: &str) -> Result<Vec<u8>, ContainerError> {
        let mut serial = [0u8; 8];
        fill_os_random(&mut serial)?;
        serial[0] &= 0x7f;
        serial[0] |= 0x01; // strictly positive non-zero serial

        let dn = build_dn_sequence(common_name);
        let sig_alg = der_sha256_with_rsa_alg_id();
        let validity = {
            let mut v = Vec::new();
            v.extend_from_slice(&der_wrap(0x17, b"250101000000Z")); // UTCTime 2025-01-01
            v.extend_from_slice(&der_wrap(0x18, b"20500101000000Z")); // GeneralizedTime 2050-01-01
            der_wrap(0x30, &v)
        };
        let spki = self.public_key_spki_der();

        let mut tbs_body = Vec::new();
        // [0] EXPLICIT version = v3 (2)
        tbs_body.extend_from_slice(&der_wrap(0xa0, &der_integer_unsigned(&[2])));
        tbs_body.extend_from_slice(&der_integer_unsigned(&serial));
        tbs_body.extend_from_slice(&sig_alg);
        tbs_body.extend_from_slice(&dn); // issuer
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&dn); // subject
        tbs_body.extend_from_slice(&spki);
        let tbs = der_wrap(0x30, &tbs_body);

        let sig_bytes = self.sign_pkcs1v15(&tbs, RsaHashAlg::Sha256)?;

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&sig_alg);
        cert_body.extend_from_slice(&der_bit_string(&sig_bytes));
        Ok(der_wrap(0x30, &cert_body))
    }
}

/// Builds a standard DER-encoded PKCS#7 / CMS `SignedData` block (`META-INF/CERT.RSA`)
/// signing `sf_bytes` (JAR v1 `.SF` manifest) with SHA-256 + RSA PKCS#1 v1.5.
pub fn build_pkcs7_signed_data_der(
    cert_der: &[u8],
    sf_bytes: &[u8],
    key: &RsaPrivateKey,
) -> Result<Vec<u8>, ContainerError> {
    let (issuer_full, serial_full) =
        extract_cert_issuer_and_serial_der(cert_der).ok_or_else(|| {
            ContainerError::InvalidArchive(
                "cannot extract issuer/serial from X.509 certificate".into(),
            )
        })?;
    let sig_bytes = key.sign_pkcs1v15(sf_bytes, RsaHashAlg::Sha256)?;

    // DigestAlgorithmIdentifier: SHA-256 (2.16.840.1.101.3.4.2.1) + NULL
    let sha256_alg_id = der_sha256_alg_id();
    let digest_algs = der_wrap(0x31, &sha256_alg_id);

    // EncapsulatedContentInfo: pkcs7-data (1.2.840.113549.1.7.1), detached (no content)
    let pkcs7_data_oid = der_wrap(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01],
    );
    let encap_content = der_wrap(0x30, &pkcs7_data_oid);

    // [0] IMPLICIT certificates SET containing cert_der
    let certs_block = der_wrap(0xa0, cert_der);

    // SignerInfo ::= SEQUENCE { version(1), issuerAndSerialNumber, digestAlg, digestEncryptionAlg, encryptedDigest }
    let mut ias = Vec::with_capacity(issuer_full.len() + serial_full.len());
    ias.extend_from_slice(issuer_full);
    ias.extend_from_slice(serial_full);
    let issuer_and_serial = der_wrap(0x30, &ias);

    let mut signer_info_body = Vec::new();
    signer_info_body.extend_from_slice(&der_integer_unsigned(&[1])); // version = 1
    signer_info_body.extend_from_slice(&issuer_and_serial);
    signer_info_body.extend_from_slice(&sha256_alg_id);
    signer_info_body.extend_from_slice(&der_rsa_encryption_alg_id());
    signer_info_body.extend_from_slice(&der_wrap(0x04, &sig_bytes));
    let signer_infos = der_wrap(0x31, &der_wrap(0x30, &signer_info_body));

    // SignedData ::= SEQUENCE { version(1), digestAlgorithms, contentInfo, [0] certs, signerInfos }
    let mut sd_body = Vec::new();
    sd_body.extend_from_slice(&der_integer_unsigned(&[1]));
    sd_body.extend_from_slice(&digest_algs);
    sd_body.extend_from_slice(&encap_content);
    sd_body.extend_from_slice(&certs_block);
    sd_body.extend_from_slice(&signer_infos);
    let signed_data = der_wrap(0x30, &sd_body);

    // ContentInfo ::= SEQUENCE { pkcs7-signedData OID, [0] EXPLICIT SignedData }
    let pkcs7_signed_data_oid = der_wrap(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02],
    );
    let mut ci_body = Vec::new();
    ci_body.extend_from_slice(&pkcs7_signed_data_oid);
    ci_body.extend_from_slice(&der_wrap(0xa0, &signed_data));
    Ok(der_wrap(0x30, &ci_body))
}

/// Extracts `(modulus_be, exponent_be)` from an X.509 SubjectPublicKeyInfo DER blob.
pub fn extract_rsa_pubkey_from_spki_der(spki_der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let spki = read_der_tlv(spki_der)?;
    if spki.tag != 0x30 {
        return None;
    }
    let alg = read_der_tlv(spki.content)?;
    let bit_str = read_der_tlv(alg.rest)?;
    if bit_str.tag != 0x03 || bit_str.content.is_empty() || bit_str.content[0] != 0 {
        return None;
    }
    let rsa_pub = read_der_tlv(&bit_str.content[1..])?;
    if rsa_pub.tag != 0x30 {
        return None;
    }
    let n_item = read_der_tlv(rsa_pub.content)?;
    if n_item.tag != 0x02 {
        return None;
    }
    let e_item = read_der_tlv(n_item.rest)?;
    if e_item.tag != 0x02 {
        return None;
    }
    Some((
        strip_leading_zero(n_item.content).to_vec(),
        strip_leading_zero(e_item.content).to_vec(),
    ))
}

/// Extracts `(modulus_be, exponent_be)` from an X.509 DER certificate.
pub fn extract_rsa_pubkey_from_cert_der(cert_der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let spki_full = extract_cert_spki_full_der(cert_der)?;
    extract_rsa_pubkey_from_spki_der(spki_full)
}

/// Extracts the exact raw `SubjectPublicKeyInfo` DER slice from an X.509 DER certificate.
pub fn extract_cert_spki_full_der(cert_der: &[u8]) -> Option<&[u8]> {
    let cert_seq = read_der_tlv(cert_der)?;
    if cert_seq.tag != 0x30 {
        return None;
    }
    let tbs = read_der_tlv(cert_seq.content)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let first = read_der_tlv(tbs.content)?;
    let serial = if first.tag == 0xa0 {
        read_der_tlv(first.rest)?
    } else {
        first
    };
    let sig_alg = read_der_tlv(serial.rest)?;
    let issuer = read_der_tlv(sig_alg.rest)?;
    let validity = read_der_tlv(issuer.rest)?;
    let subject = read_der_tlv(validity.rest)?;
    let spki = read_der_tlv(subject.rest)?;
    Some(spki.full)
}

pub(crate) fn extract_cert_issuer_and_serial_der(cert_der: &[u8]) -> Option<(&[u8], &[u8])> {
    let cert_seq = read_der_tlv(cert_der)?;
    let tbs = read_der_tlv(cert_seq.content)?;
    let first = read_der_tlv(tbs.content)?;
    let serial = if first.tag == 0xa0 {
        read_der_tlv(first.rest)?
    } else {
        first
    };
    let sig_alg = read_der_tlv(serial.rest)?;
    let issuer = read_der_tlv(sig_alg.rest)?;
    Some((issuer.full, serial.full))
}

// ============================= Local Debug Key Management =============================

/// Loads a user-provided PEM key + PEM/DER cert, OR generates and caches a fresh local
/// RSA-2048 debug signing identity under `<cache_dir>/debug-key/` (never hardcoded in repo).
pub fn load_or_create_signing_identity(
    key_path: Option<&Path>,
    cert_path: Option<&Path>,
    cache_dir: &Path,
) -> Result<(RsaPrivateKey, Vec<u8>, String), ContainerError> {
    if let (Some(kp), Some(cp)) = (key_path, cert_path) {
        let key_text = fs::read_to_string(kp)?;
        let key = RsaPrivateKey::from_pem(&key_text)?;
        let cert_raw = fs::read(cp)?;
        let cert_der = if cert_raw.starts_with(b"-----BEGIN") {
            let text = std::str::from_utf8(&cert_raw)
                .map_err(|_| ContainerError::InvalidArchive("invalid UTF-8 cert PEM".into()))?;
            decode_pem_first_block(text)
                .ok_or_else(|| ContainerError::InvalidArchive("invalid X.509 PEM cert".into()))?
        } else {
            cert_raw
        };
        return Ok((key, cert_der, kp.display().to_string()));
    }
    if key_path.is_some() || cert_path.is_some() {
        return Err(ContainerError::InvalidArchive(
            "both --key and --cert must be supplied together (or omit both to use local FE debug key)"
                .into(),
        ));
    }

    let dir = cache_dir.join("debug-key");
    let kp: PathBuf = dir.join("fe-debug.key.pem");
    let cp: PathBuf = dir.join("fe-debug.cert.pem");
    if kp.is_file()
        && cp.is_file()
        && let Ok(key_text) = fs::read_to_string(&kp)
        && let Ok(cert_text) = fs::read_to_string(&cp)
        && let Ok(key) = RsaPrivateKey::from_pem(&key_text)
        && let Some(cert_der) = decode_pem_first_block(&cert_text)
    {
        return Ok((key, cert_der, kp.display().to_string()));
    }

    fs::create_dir_all(&dir)?;
    let key = RsaPrivateKey::generate(2048)?;
    let cert_der = key.build_self_signed_x509_der("FE Local Debug Signer")?;
    let key_pem = key.to_pkcs1_pem();
    let cert_pem = encode_pem("CERTIFICATE", &cert_der);

    fs::write(&kp, &key_pem)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&kp, fs::Permissions::from_mode(0o600));
    }
    fs::write(&cp, &cert_pem)?;
    Ok((key, cert_der, kp.display().to_string()))
}

// ============================= Prime Generation (OS CSPRNG + Miller-Rabin) =============================

const SMALL_PRIMES: &[u32] = &[
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
    197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307,
    311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421,
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541, 547,
];

#[cfg(unix)]
pub(crate) fn fill_os_random(buf: &mut [u8]) -> Result<(), ContainerError> {
    use std::fs::File;
    use std::io::Read;
    let mut f = File::open("/dev/urandom")?;
    f.read_exact(buf)?;
    Ok(())
}

#[cfg(windows)]
pub(crate) fn fill_os_random(buf: &mut [u8]) -> Result<(), ContainerError> {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
    if buf.is_empty() {
        return Ok(());
    }
    let len = u32::try_from(buf.len())
        .map_err(|_| ContainerError::InvalidArchive("random buffer length exceeds u32".into()))?;
    let status = unsafe {
        BCryptGenRandom(
            core::ptr::null_mut(),
            buf.as_mut_ptr(),
            len,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(ContainerError::InvalidArchive(format!(
            "Windows BCryptGenRandom failed with NTSTATUS 0x{:08x}",
            status as u32
        )));
    }
    Ok(())
}

fn generate_prime(bits: usize) -> Result<BigUint, ContainerError> {
    let byte_len = bits.div_ceil(8);
    let mut raw = vec![0u8; byte_len];
    let top_bit = (bits - 1) % 8;
    let top_mask = if top_bit == 7 {
        0xffu8
    } else {
        (1u8 << (top_bit + 1)) - 1
    };

    loop {
        fill_os_random(&mut raw)?;
        // Set top two bits so p*q reliably has full target bit length, and set LSB to ensure odd.
        raw[0] &= top_mask;
        raw[0] |= 1u8 << top_bit;
        if top_bit >= 1 {
            raw[0] |= 1u8 << (top_bit - 1);
        } else if raw.len() > 1 {
            raw[1] |= 0x80;
        }
        *raw.last_mut().unwrap() |= 1;

        let mut cand = BigUint::from_be_bytes(&raw);
        // Step through odd offsets by +2 up to 1024 times using fast small-prime remainder sieve
        let rems: Vec<u32> = SMALL_PRIMES.iter().map(|&sp| cand.rem_u32(sp)).collect();
        let two = BigUint::from_u64(2);
        for step in 0..1024u32 {
            let composite = SMALL_PRIMES
                .iter()
                .enumerate()
                .any(|(i, &sp)| (rems[i] + (step * 2) % sp).is_multiple_of(sp));
            if !composite && cand.bit_len() == bits && is_probable_prime(&cand) {
                return Ok(cand);
            }
            cand = cand.add(&two);
        }
    }
}

fn is_probable_prime(n: &BigUint) -> bool {
    if !n.is_odd() || n.bit_len() < 3 {
        return false;
    }
    let one = BigUint::one();
    let n_minus_1 = n.sub(&one).unwrap();
    // Write n - 1 = d * 2^s
    let mut s = 0usize;
    while !n_minus_1.get_bit(s) {
        s += 1;
    }
    let d = n_minus_1.shr_bits(s);

    // 12 deterministic prime witnesses (error probability < 4^-12 for random 512/1024-bit numbers)
    const WITNESSES: &[u64] = &[2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    for &a_u64 in WITNESSES {
        let a = BigUint::from_u64(a_u64);
        if &a >= n {
            continue;
        }
        let mut x = a.modpow(&d, n);
        if x.is_one() || x == n_minus_1 {
            continue;
        }
        let mut passed = false;
        for _ in 1..s {
            x = x.mul(&x).rem(n);
            if x == n_minus_1 {
                passed = true;
                break;
            }
        }
        if !passed {
            return false;
        }
    }
    true
}

// ============================= Minimal ASN.1 DER & PEM Helpers =============================

#[derive(Clone, Copy)]
pub(crate) struct DerTlv<'a> {
    pub(crate) tag: u8,
    pub(crate) content: &'a [u8],
    pub(crate) full: &'a [u8],
    pub(crate) rest: &'a [u8],
}

pub(crate) fn read_der_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    let &tag = input.first()?;
    let &lb = input.get(1)?;
    let (len, hdr) = if (lb & 0x80) == 0 {
        (lb as usize, 2usize)
    } else {
        let cnt = (lb & 0x7f) as usize;
        if cnt == 0 || cnt > 4 || input.len() < 2 + cnt {
            return None;
        }
        let mut l = 0usize;
        for &b in &input[2..2 + cnt] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + cnt)
    };
    let end = hdr.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some(DerTlv {
        tag,
        content: &input[hdr..end],
        full: &input[..end],
        rest: &input[end..],
    })
}

pub(crate) fn strip_leading_zero(b: &[u8]) -> &[u8] {
    if b.len() > 1 && b[0] == 0 { &b[1..] } else { b }
}

pub(crate) fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}

pub(crate) fn der_integer_unsigned(be: &[u8]) -> Vec<u8> {
    let mut s = be;
    while s.len() > 1 && s[0] == 0 {
        s = &s[1..];
    }
    if s.is_empty() {
        return der_wrap(0x02, &[0]);
    }
    if (s[0] & 0x80) != 0 {
        let mut padded = Vec::with_capacity(s.len() + 1);
        padded.push(0);
        padded.extend_from_slice(s);
        der_wrap(0x02, &padded)
    } else {
        der_wrap(0x02, s)
    }
}

pub(crate) fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0); // 0 unused bits
    body.extend_from_slice(bytes);
    der_wrap(0x03, &body)
}

fn der_rsa_encryption_alg_id() -> Vec<u8> {
    // 1.2.840.113549.1.1.1 + NULL
    let mut body = Vec::new();
    body.extend_from_slice(&der_wrap(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
    ));
    body.extend_from_slice(&[0x05, 0x00]);
    der_wrap(0x30, &body)
}

fn der_sha256_with_rsa_alg_id() -> Vec<u8> {
    // 1.2.840.113549.1.1.11 + NULL
    let mut body = Vec::new();
    body.extend_from_slice(&der_wrap(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
    ));
    body.extend_from_slice(&[0x05, 0x00]);
    der_wrap(0x30, &body)
}

pub(crate) fn der_sha256_alg_id() -> Vec<u8> {
    // 2.16.840.1.101.3.4.2.1 + NULL
    let mut body = Vec::new();
    body.extend_from_slice(&der_wrap(
        0x06,
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
    ));
    body.extend_from_slice(&[0x05, 0x00]);
    der_wrap(0x30, &body)
}

pub(crate) fn build_dn_sequence(cn: &str) -> Vec<u8> {
    // RDN: CN=<cn>, O=FE
    let cn_atv = {
        let mut b = Vec::new();
        b.extend_from_slice(&der_wrap(0x06, &[0x55, 0x04, 0x03])); // 2.5.4.3 CN
        b.extend_from_slice(&der_wrap(0x0c, cn.as_bytes())); // UTF8String
        der_wrap(0x31, &der_wrap(0x30, &b))
    };
    let o_atv = {
        let mut b = Vec::new();
        b.extend_from_slice(&der_wrap(0x06, &[0x55, 0x04, 0x0a])); // 2.5.4.10 O
        b.extend_from_slice(&der_wrap(0x0c, b"FE Reverse Workbench"));
        der_wrap(0x31, &der_wrap(0x30, &b))
    };
    let mut body = Vec::new();
    body.extend_from_slice(&cn_atv);
    body.extend_from_slice(&o_atv);
    der_wrap(0x30, &body)
}

pub fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64_encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

pub(crate) fn decode_pem_first_block(pem: &str) -> Option<Vec<u8>> {
    let mut inside = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN ") {
            inside = true;
            continue;
        }
        if t.starts_with("-----END ") {
            break;
        }
        if inside {
            b64.push_str(t);
        }
    }
    if b64.is_empty() {
        return None;
    }
    base64_decode(&b64)
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let mut v = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            v[i] = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' => {
                    pad += 1;
                    0
                }
                _ => return None,
            };
        }
        out.push((v[0] << 2) | (v[1] >> 4));
        if pad < 2 {
            out.push((v[1] << 4) | (v[2] >> 2));
        }
        if pad == 0 {
            out.push((v[2] << 6) | v[3]);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::{extract_pkcs7_certificates, parse_x509_der};

    #[test]
    fn rsa_keygen_sign_verify_pem_x509_and_pkcs7_roundtrip() {
        // Use 512-bit key in debug unit tests for fast (<50ms) full math verification
        let key = RsaPrivateKey::generate(512).expect("generate 512-bit RSA test key");
        let pem = key.to_pkcs1_pem();
        let reloaded = RsaPrivateKey::from_pem(&pem).expect("reload PEM");
        assert_eq!(reloaded.n, key.n);
        assert_eq!(reloaded.d, key.d);

        let cert_der = key
            .build_self_signed_x509_der("FE Unit Test")
            .expect("build X.509 cert");
        let parsed = parse_x509_der(&cert_der).expect("parse generated X.509 cert");
        assert!(parsed.subject.contains("CN=FE Unit Test"));
        assert_eq!(parsed.signature_algorithm, "SHA256withRSA");
        assert_eq!(parsed.public_key_algorithm, "RSA");

        let (n_be, e_be) =
            extract_rsa_pubkey_from_cert_der(&cert_der).expect("extract RSA pubkey from cert");
        let msg = b"FE APK Signature Scheme v2 signed_data payload";
        let sig = key
            .sign_pkcs1v15(msg, RsaHashAlg::Sha256)
            .expect("sign payload");
        assert!(verify_rsa_pkcs1v15(
            &n_be,
            &e_be,
            &sig,
            msg,
            RsaHashAlg::Sha256
        ));
        // Tampered message must fail verification
        assert!(!verify_rsa_pkcs1v15(
            &n_be,
            &e_be,
            &sig,
            b"tampered payload",
            RsaHashAlg::Sha256
        ));

        // PKCS#7 SignedData round-trip
        let pkcs7 = build_pkcs7_signed_data_der(&cert_der, msg, &key).expect("build PKCS#7");
        let certs = extract_pkcs7_certificates(&pkcs7);
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].sha256, parsed.sha256);
    }
}
