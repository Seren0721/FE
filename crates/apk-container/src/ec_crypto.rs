//! Pure-Rust NIST P-256 (`secp256r1`) & P-384 (`secp384r1`) Elliptic Curve DSA (ECDSA)
//! cryptographic verification, signing, SEC1/PKCS#8 parsing, X.509 cert & PKCS#7 builder.
//!
//! Zero external crypto crates — enables full `apksigner` ECDSA (`0x0201` / `0x0202`) support
//! offline across macOS, Windows, and Linux.

use crate::ContainerError;
use crate::rsa_crypto::{
    BigUint, RsaHashAlg, build_dn_sequence, decode_pem_first_block, der_bit_string,
    der_integer_unsigned, der_sha256_alg_id, der_wrap, extract_cert_issuer_and_serial_der,
    extract_cert_spki_full_der, fill_os_random, read_der_tlv, strip_leading_zero,
};
use sha2::{Digest, Sha256, Sha512};

/// OID bytes for `id-ecPublicKey` (`1.2.840.10045.2.1`).
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// OID bytes for `prime256v1` / NIST P-256 (`1.2.840.10045.3.1.7`).
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// OID bytes for `secp384r1` / NIST P-384 (`1.3.132.0.34`).
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
/// OID bytes for `ecdsa-with-SHA256` (`1.2.840.10045.4.3.2`).
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
/// OID bytes for `ecdsa-with-SHA384` (`1.2.840.10045.4.3.3`).
const OID_ECDSA_WITH_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcCurve {
    P256,
    P384,
}

impl EcCurve {
    pub fn coord_bytes(self) -> usize {
        match self {
            EcCurve::P256 => 32,
            EcCurve::P384 => 48,
        }
    }

    pub fn oid_bytes(self) -> &'static [u8] {
        match self {
            EcCurve::P256 => OID_PRIME256V1,
            EcCurve::P384 => OID_SECP384R1,
        }
    }

    fn params(self) -> CurveParams {
        match self {
            EcCurve::P256 => CurveParams {
                p: hex_big("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
                b: hex_big("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
                gx: hex_big("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
                gy: hex_big("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
                n: hex_big("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
            },
            EcCurve::P384 => CurveParams {
                p: hex_big(
                    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
                ),
                b: hex_big(
                    "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
                ),
                gx: hex_big(
                    "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
                ),
                gy: hex_big(
                    "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
                ),
                n: hex_big(
                    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
                ),
            },
        }
    }
}

struct CurveParams {
    p: BigUint,
    b: BigUint,
    gx: BigUint,
    gy: BigUint,
    n: BigUint,
}

#[derive(Clone)]
struct JacPoint {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

impl JacPoint {
    fn infinity() -> Self {
        Self {
            x: BigUint::one(),
            y: BigUint::one(),
            z: BigUint::zero(),
        }
    }

    fn from_affine(x: BigUint, y: BigUint) -> Self {
        Self {
            x,
            y,
            z: BigUint::one(),
        }
    }

    fn is_infinity(&self) -> bool {
        self.z.is_zero()
    }
}

// Field operations modulo prime `p`
fn mod_add(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    let s = a.add(b);
    if &s >= p { s.sub(p).unwrap() } else { s }
}

fn mod_sub(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    if a >= b {
        a.sub(b).unwrap()
    } else {
        a.add(p).sub(b).unwrap()
    }
}

fn mod_mul(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    a.mul(b).rem(p)
}

/// Jacobian point doubling for Weierstrass curves with `a = p - 3` (P-256 and P-384).
fn point_double(pt: &JacPoint, p: &BigUint) -> JacPoint {
    if pt.is_infinity() || pt.y.is_zero() {
        return JacPoint::infinity();
    }
    let y2 = mod_mul(&pt.y, &pt.y, p);
    let y4 = mod_mul(&y2, &y2, p);
    let z2 = mod_mul(&pt.z, &pt.z, p);

    // S = 4 * X * Y^2
    let xy2 = mod_mul(&pt.x, &y2, p);
    let two_xy2 = mod_add(&xy2, &xy2, p);
    let s = mod_add(&two_xy2, &two_xy2, p);

    // M = 3 * (X - Z^2) * (X + Z^2)
    let x_minus_z2 = mod_sub(&pt.x, &z2, p);
    let x_plus_z2 = mod_add(&pt.x, &z2, p);
    let prod = mod_mul(&x_minus_z2, &x_plus_z2, p);
    let m = mod_add(&mod_add(&prod, &prod, p), &prod, p);

    // X3 = M^2 - 2*S
    let m2 = mod_mul(&m, &m, p);
    let two_s = mod_add(&s, &s, p);
    let x3 = mod_sub(&m2, &two_s, p);

    // Y3 = M*(S - X3) - 8*Y^4
    let two_y4 = mod_add(&y4, &y4, p);
    let four_y4 = mod_add(&two_y4, &two_y4, p);
    let eight_y4 = mod_add(&four_y4, &four_y4, p);
    let y3 = mod_sub(&mod_mul(&m, &mod_sub(&s, &x3, p), p), &eight_y4, p);

    // Z3 = 2 * Y * Z
    let yz = mod_mul(&pt.y, &pt.z, p);
    let z3 = mod_add(&yz, &yz, p);

    JacPoint {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// Jacobian point addition `P1 + P2`.
fn point_add(p1: &JacPoint, p2: &JacPoint, p: &BigUint) -> JacPoint {
    if p1.is_infinity() {
        return p2.clone();
    }
    if p2.is_infinity() {
        return p1.clone();
    }
    let z1z1 = mod_mul(&p1.z, &p1.z, p);
    let z2z2 = mod_mul(&p2.z, &p2.z, p);
    let u1 = mod_mul(&p1.x, &z2z2, p);
    let u2 = mod_mul(&p2.x, &z1z1, p);
    let s1 = mod_mul(&p1.y, &mod_mul(&p2.z, &z2z2, p), p);
    let s2 = mod_mul(&p2.y, &mod_mul(&p1.z, &z1z1, p), p);

    if u1 == u2 {
        if s1 != s2 {
            return JacPoint::infinity();
        }
        return point_double(p1, p);
    }

    let h = mod_sub(&u2, &u1, p);
    let r = mod_sub(&s2, &s1, p);
    let hh = mod_mul(&h, &h, p);
    let hhh = mod_mul(&h, &hh, p);
    let u1hh = mod_mul(&u1, &hh, p);

    // X3 = R^2 - H^3 - 2 * U1 * H^2
    let r2 = mod_mul(&r, &r, p);
    let x3 = mod_sub(&mod_sub(&r2, &hhh, p), &mod_add(&u1hh, &u1hh, p), p);
    // Y3 = R * (U1 * H^2 - X3) - S1 * H^3
    let y3 = mod_sub(
        &mod_mul(&r, &mod_sub(&u1hh, &x3, p), p),
        &mod_mul(&s1, &hhh, p),
        p,
    );
    // Z3 = H * Z1 * Z2
    let z3 = mod_mul(&h, &mod_mul(&p1.z, &p2.z, p), p);

    JacPoint {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn scalar_mul(k: &BigUint, base: &JacPoint, p: &BigUint) -> JacPoint {
    let mut acc = JacPoint::infinity();
    let mut addend = base.clone();
    for bit in 0..k.bit_len() {
        if k.get_bit(bit) {
            acc = point_add(&acc, &addend, p);
        }
        addend = point_double(&addend, p);
    }
    acc
}

fn to_affine(pt: &JacPoint, p: &BigUint) -> Option<(BigUint, BigUint)> {
    if pt.is_infinity() {
        return None;
    }
    let z_inv = pt.z.modinv(p)?;
    let z_inv2 = mod_mul(&z_inv, &z_inv, p);
    let z_inv3 = mod_mul(&z_inv2, &z_inv, p);
    Some((mod_mul(&pt.x, &z_inv2, p), mod_mul(&pt.y, &z_inv3, p)))
}

fn is_on_curve(x: &BigUint, y: &BigUint, params: &CurveParams) -> bool {
    if x >= &params.p || y >= &params.p {
        return false;
    }
    // y^2 == x^3 - 3x + b (mod p)
    let lhs = mod_mul(y, y, &params.p);
    let x2 = mod_mul(x, x, &params.p);
    let x3 = mod_mul(&x2, x, &params.p);
    let three_x = mod_add(&mod_add(x, x, &params.p), x, &params.p);
    let rhs = mod_add(&mod_sub(&x3, &three_x, &params.p), &params.b, &params.p);
    lhs == rhs
}

/// Parses an SEC1 uncompressed (`0x04 || X || Y`) or compressed (`0x02`/`0x03 || X`) EC point.
fn decode_ec_point(curve: EcCurve, bytes: &[u8]) -> Option<(BigUint, BigUint)> {
    let clen = curve.coord_bytes();
    let params = curve.params();
    if bytes.len() == 1 + 2 * clen && bytes[0] == 0x04 {
        let x = BigUint::from_be_bytes(&bytes[1..1 + clen]);
        let y = BigUint::from_be_bytes(&bytes[1 + clen..]);
        return is_on_curve(&x, &y, &params).then_some((x, y));
    }
    if bytes.len() == 1 + clen && (bytes[0] == 0x02 || bytes[0] == 0x03) {
        // Decompress: p ≡ 3 (mod 4) for both P-256 and P-384, so sqrt(a) = a^((p+1)/4) mod p!
        let x = BigUint::from_be_bytes(&bytes[1..]);
        if x >= params.p {
            return None;
        }
        let x2 = mod_mul(&x, &x, &params.p);
        let x3 = mod_mul(&x2, &x, &params.p);
        let three_x = mod_add(&mod_add(&x, &x, &params.p), &x, &params.p);
        let rhs = mod_add(&mod_sub(&x3, &three_x, &params.p), &params.b, &params.p);
        let exp = params.p.add(&BigUint::one()).shr_bits(2);
        let mut y = rhs.modpow(&exp, &params.p);
        if mod_mul(&y, &y, &params.p) != rhs {
            return None;
        }
        let want_odd = bytes[0] == 0x03;
        if y.is_odd() != want_odd {
            y = params.p.sub(&y)?;
        }
        return Some((x, y));
    }
    None
}

fn digest_to_scalar(curve: EcCurve, message: &[u8], alg: RsaHashAlg) -> BigUint {
    let hash = match alg {
        RsaHashAlg::Sha256 => Sha256::digest(message).to_vec(),
        RsaHashAlg::Sha512 => Sha512::digest(message).to_vec(),
    };
    let take = hash.len().min(curve.coord_bytes());
    BigUint::from_be_bytes(&hash[..take])
}

/// Verifies an ASN.1 DER-encoded ECDSA signature `(r, s)` over `message` against an SEC1 public key.
pub fn verify_ecdsa_der(
    curve: EcCurve,
    pubkey_sec1: &[u8],
    der_sig: &[u8],
    message: &[u8],
    alg: RsaHashAlg,
) -> bool {
    let Some((qx, qy)) = decode_ec_point(curve, pubkey_sec1) else {
        return false;
    };
    let Some((r, s)) = decode_der_ecdsa_sig(der_sig) else {
        return false;
    };
    let params = curve.params();
    if r.is_zero() || r >= params.n || s.is_zero() || s >= params.n {
        return false;
    }
    let z = digest_to_scalar(curve, message, alg).rem(&params.n);
    let Some(w) = s.modinv(&params.n) else {
        return false;
    };
    let u1 = z.mul(&w).rem(&params.n);
    let u2 = r.mul(&w).rem(&params.n);

    let g = JacPoint::from_affine(params.gx, params.gy);
    let q = JacPoint::from_affine(qx, qy);
    let p1 = scalar_mul(&u1, &g, &params.p);
    let p2 = scalar_mul(&u2, &q, &params.p);
    let sum = point_add(&p1, &p2, &params.p);
    let Some((rx, _)) = to_affine(&sum, &params.p) else {
        return false;
    };
    rx.rem(&params.n) == r
}

fn decode_der_ecdsa_sig(der: &[u8]) -> Option<(BigUint, BigUint)> {
    let seq = read_der_tlv(der)?;
    if seq.tag != 0x30 {
        return None;
    }
    let r_item = read_der_tlv(seq.content)?;
    if r_item.tag != 0x02 {
        return None;
    }
    let s_item = read_der_tlv(r_item.rest)?;
    if s_item.tag != 0x02 {
        return None;
    }
    Some((
        BigUint::from_be_bytes(strip_leading_zero(r_item.content)),
        BigUint::from_be_bytes(strip_leading_zero(s_item.content)),
    ))
}

fn encode_der_ecdsa_sig(r: &BigUint, s: &BigUint) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&der_integer_unsigned(&r.to_be_bytes()));
    body.extend_from_slice(&der_integer_unsigned(&s.to_be_bytes()));
    der_wrap(0x30, &body)
}

/// Extracts `(EcCurve, pubkey_sec1_bytes)` from an X.509 `SubjectPublicKeyInfo` DER blob.
pub fn extract_ec_pubkey_from_spki_der(spki_der: &[u8]) -> Option<(EcCurve, Vec<u8>)> {
    let spki = read_der_tlv(spki_der)?;
    if spki.tag != 0x30 {
        return None;
    }
    let alg = read_der_tlv(spki.content)?;
    if alg.tag != 0x30 {
        return None;
    }
    let key_oid = read_der_tlv(alg.content)?;
    if key_oid.tag != 0x06 || key_oid.content != OID_EC_PUBLIC_KEY {
        return None;
    }
    let curve_oid = read_der_tlv(key_oid.rest)?;
    if curve_oid.tag != 0x06 {
        return None;
    }
    let curve = if curve_oid.content == OID_PRIME256V1 {
        EcCurve::P256
    } else if curve_oid.content == OID_SECP384R1 {
        EcCurve::P384
    } else {
        return None;
    };
    let bit_str = read_der_tlv(alg.rest)?;
    if bit_str.tag != 0x03 || bit_str.content.is_empty() || bit_str.content[0] != 0 {
        return None;
    }
    Some((curve, bit_str.content[1..].to_vec()))
}

/// Extracts `(EcCurve, pubkey_sec1_bytes)` from an X.509 DER certificate.
pub fn extract_ec_pubkey_from_cert_der(cert_der: &[u8]) -> Option<(EcCurve, Vec<u8>)> {
    let spki = extract_cert_spki_full_der(cert_der)?;
    extract_ec_pubkey_from_spki_der(spki)
}

// ============================= EC Private Key & Signing =============================

#[derive(Debug, Clone)]
pub struct EcPrivateKey {
    pub curve: EcCurve,
    pub d: BigUint,
    pub pub_x: BigUint,
    pub pub_y: BigUint,
}

impl EcPrivateKey {
    /// Generates a fresh ECDSA private key on NIST P-256 or P-384 using OS CSPRNG.
    pub fn generate(curve: EcCurve) -> Result<Self, ContainerError> {
        let params = curve.params();
        let mut buf = vec![0u8; curve.coord_bytes()];
        loop {
            fill_os_random(&mut buf)?;
            let d = BigUint::from_be_bytes(&buf);
            if !d.is_zero() && d < params.n {
                return Self::from_scalar(curve, d);
            }
        }
    }

    pub fn from_scalar(curve: EcCurve, d: BigUint) -> Result<Self, ContainerError> {
        let params = curve.params();
        if d.is_zero() || d >= params.n {
            return Err(ContainerError::InvalidArchive(
                "EC private key scalar out of curve order bounds".into(),
            ));
        }
        let g = JacPoint::from_affine(params.gx, params.gy);
        let q = scalar_mul(&d, &g, &params.p);
        let (pub_x, pub_y) = to_affine(&q, &params.p).ok_or_else(|| {
            ContainerError::InvalidArchive("invalid EC public point at infinity".into())
        })?;
        Ok(Self {
            curve,
            d,
            pub_x,
            pub_y,
        })
    }

    /// Parses either SEC1 (`BEGIN EC PRIVATE KEY`) or PKCS#8 (`BEGIN PRIVATE KEY`) PEM.
    pub fn from_pem(pem: &str) -> Result<Self, ContainerError> {
        let der = decode_pem_first_block(pem)
            .ok_or_else(|| ContainerError::InvalidArchive("invalid EC PEM private key".into()))?;
        Self::from_der(&der)
    }

    /// Parses either PKCS#8 `PrivateKeyInfo` DER or SEC1 `ECPrivateKey` DER (P-256 / P-384).
    pub fn from_der(der: &[u8]) -> Result<Self, ContainerError> {
        let seq = read_der_tlv(der).filter(|t| t.tag == 0x30).ok_or_else(|| {
            ContainerError::InvalidArchive("expected ASN.1 SEQUENCE for EC key".into())
        })?;
        let ver = read_der_tlv(seq.content)
            .ok_or_else(|| ContainerError::InvalidArchive("truncated EC key version".into()))?;
        let next = read_der_tlv(ver.rest)
            .ok_or_else(|| ContainerError::InvalidArchive("truncated EC key body".into()))?;

        // PKCS#8 PrivateKeyInfo: version(0), AlgorithmIdentifier { ecPublicKey, curveOid }, OCTET STRING(SEC1)
        if next.tag == 0x30 {
            let key_oid = read_der_tlv(next.content)
                .filter(|t| t.tag == 0x06 && t.content == OID_EC_PUBLIC_KEY)
                .ok_or_else(|| {
                    ContainerError::InvalidArchive("PKCS#8 key is not id-ecPublicKey".into())
                })?;
            let curve_oid = read_der_tlv(key_oid.rest)
                .filter(|t| t.tag == 0x06)
                .ok_or_else(|| {
                    ContainerError::InvalidArchive("missing EC curve OID in PKCS#8".into())
                })?;
            let curve = curve_from_oid(curve_oid.content)?;
            let oct = read_der_tlv(next.rest)
                .filter(|t| t.tag == 0x04)
                .ok_or_else(|| {
                    ContainerError::InvalidArchive(
                        "missing PKCS#8 EC privateKey OCTET STRING".into(),
                    )
                })?;
            return Self::parse_sec1_der(oct.content, Some(curve));
        }

        Self::parse_sec1_der(der, None)
    }

    fn parse_sec1_der(der: &[u8], hint_curve: Option<EcCurve>) -> Result<Self, ContainerError> {
        let seq = read_der_tlv(der)
            .filter(|t| t.tag == 0x30)
            .ok_or_else(|| ContainerError::InvalidArchive("invalid SEC1 ECPrivateKey".into()))?;
        let ver = read_der_tlv(seq.content)
            .filter(|t| t.tag == 0x02)
            .ok_or_else(|| ContainerError::InvalidArchive("invalid SEC1 version".into()))?;
        let priv_oct = read_der_tlv(ver.rest)
            .filter(|t| t.tag == 0x04)
            .ok_or_else(|| {
                ContainerError::InvalidArchive("missing SEC1 privateKey bytes".into())
            })?;

        let mut curve = hint_curve;
        let mut cur = priv_oct.rest;
        while let Some(item) = read_der_tlv(cur) {
            if item.tag == 0xa0
                && let Some(oid) = read_der_tlv(item.content)
                && oid.tag == 0x06
            {
                curve = Some(curve_from_oid(oid.content)?);
            }
            cur = item.rest;
        }
        let resolved_curve = match curve {
            Some(c) => c,
            None => match priv_oct.content.len() {
                32 => EcCurve::P256,
                48 => EcCurve::P384,
                n => {
                    return Err(ContainerError::InvalidArchive(format!(
                        "unsupported EC key byte length {n} (supported: P-256 / P-384)"
                    )));
                }
            },
        };
        let d = BigUint::from_be_bytes(priv_oct.content);
        Self::from_scalar(resolved_curve, d)
    }

    /// Uncompressed SEC1 public key bytes (`0x04 || X || Y`).
    pub fn public_key_sec1(&self) -> Vec<u8> {
        let clen = self.curve.coord_bytes();
        let mut out = Vec::with_capacity(1 + 2 * clen);
        out.push(0x04);
        out.extend_from_slice(&self.pub_x.to_be_bytes_padded(clen).unwrap());
        out.extend_from_slice(&self.pub_y.to_be_bytes_padded(clen).unwrap());
        out
    }

    /// Encodes as X.509 `SubjectPublicKeyInfo` DER.
    pub fn public_key_spki_der(&self) -> Vec<u8> {
        let mut alg = Vec::new();
        alg.extend_from_slice(&der_wrap(0x06, OID_EC_PUBLIC_KEY));
        alg.extend_from_slice(&der_wrap(0x06, self.curve.oid_bytes()));
        let mut spki = Vec::new();
        spki.extend_from_slice(&der_wrap(0x30, &alg));
        spki.extend_from_slice(&der_bit_string(&self.public_key_sec1()));
        der_wrap(0x30, &spki)
    }

    /// Encodes as PKCS#8 `PrivateKeyInfo` DER.
    pub fn to_pkcs8_der(&self) -> Vec<u8> {
        let clen = self.curve.coord_bytes();
        let d_bytes = self.d.to_be_bytes_padded(clen).unwrap();
        let mut sec1 = Vec::new();
        sec1.extend_from_slice(&der_integer_unsigned(&[1])); // version = 1
        sec1.extend_from_slice(&der_wrap(0x04, &d_bytes));
        sec1.extend_from_slice(&der_wrap(0xa1, &der_bit_string(&self.public_key_sec1())));
        let sec1_der = der_wrap(0x30, &sec1);

        let mut alg = Vec::new();
        alg.extend_from_slice(&der_wrap(0x06, OID_EC_PUBLIC_KEY));
        alg.extend_from_slice(&der_wrap(0x06, self.curve.oid_bytes()));

        let mut pkcs8 = Vec::new();
        pkcs8.extend_from_slice(&der_integer_unsigned(&[0]));
        pkcs8.extend_from_slice(&der_wrap(0x30, &alg));
        pkcs8.extend_from_slice(&der_wrap(0x04, &sec1_der));
        der_wrap(0x30, &pkcs8)
    }

    /// Signs `message` with ECDSA (returns ASN.1 DER `SEQUENCE { r, s }`).
    pub fn sign_der(&self, message: &[u8], alg: RsaHashAlg) -> Result<Vec<u8>, ContainerError> {
        let params = self.curve.params();
        let z = digest_to_scalar(self.curve, message, alg).rem(&params.n);
        let g = JacPoint::from_affine(params.gx.clone(), params.gy.clone());
        let mut k_buf = vec![0u8; self.curve.coord_bytes()];
        let half_n = params.n.shr_bits(1);

        loop {
            fill_os_random(&mut k_buf)?;
            let k = BigUint::from_be_bytes(&k_buf);
            if k.is_zero() || k >= params.n {
                continue;
            }
            let r_pt = scalar_mul(&k, &g, &params.p);
            let Some((rx, _)) = to_affine(&r_pt, &params.p) else {
                continue;
            };
            let r = rx.rem(&params.n);
            if r.is_zero() {
                continue;
            }
            let Some(k_inv) = k.modinv(&params.n) else {
                continue;
            };
            let rd = r.mul(&self.d).rem(&params.n);
            let z_plus_rd = z.add(&rd).rem(&params.n);
            let mut s = k_inv.mul(&z_plus_rd).rem(&params.n);
            if s.is_zero() {
                continue;
            }
            // Canonical low-S normalization
            if s > half_n {
                s = params.n.sub(&s).unwrap();
            }
            return Ok(encode_der_ecdsa_sig(&r, &s));
        }
    }

    /// Generates a self-signed X.509 v3 DER certificate signed with `ecdsa-with-SHA256`.
    pub fn build_self_signed_x509_der(&self, common_name: &str) -> Result<Vec<u8>, ContainerError> {
        let mut serial = [0u8; 8];
        fill_os_random(&mut serial)?;
        serial[0] &= 0x7f;
        serial[0] |= 0x01;

        let dn = build_dn_sequence(common_name);
        let sig_alg = match self.curve {
            EcCurve::P256 => der_wrap(0x30, &der_wrap(0x06, OID_ECDSA_WITH_SHA256)),
            EcCurve::P384 => der_wrap(0x30, &der_wrap(0x06, OID_ECDSA_WITH_SHA384)),
        };
        let validity = {
            let mut v = Vec::new();
            v.extend_from_slice(&der_wrap(0x17, b"250101000000Z"));
            v.extend_from_slice(&der_wrap(0x18, b"20500101000000Z"));
            der_wrap(0x30, &v)
        };
        let spki = self.public_key_spki_der();

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&der_wrap(0xa0, &der_integer_unsigned(&[2])));
        tbs_body.extend_from_slice(&der_integer_unsigned(&serial));
        tbs_body.extend_from_slice(&sig_alg);
        tbs_body.extend_from_slice(&dn);
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&dn);
        tbs_body.extend_from_slice(&spki);
        let tbs = der_wrap(0x30, &tbs_body);

        let sig = self.sign_der(&tbs, RsaHashAlg::Sha256)?;

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&sig_alg);
        cert_body.extend_from_slice(&der_bit_string(&sig));
        Ok(der_wrap(0x30, &cert_body))
    }
}

/// Builds a DER-encoded PKCS#7 / CMS `SignedData` block (`META-INF/CERT.EC`) signing `sf_bytes`
/// with SHA-256 + ECDSA.
pub fn build_pkcs7_ecdsa_signed_data_der(
    cert_der: &[u8],
    sf_bytes: &[u8],
    key: &EcPrivateKey,
) -> Result<Vec<u8>, ContainerError> {
    let (issuer_full, serial_full) =
        extract_cert_issuer_and_serial_der(cert_der).ok_or_else(|| {
            ContainerError::InvalidArchive(
                "cannot extract issuer/serial from X.509 certificate".into(),
            )
        })?;
    let sig_bytes = key.sign_der(sf_bytes, RsaHashAlg::Sha256)?;

    let sha256_alg_id = der_sha256_alg_id();
    let digest_algs = der_wrap(0x31, &sha256_alg_id);
    let pkcs7_data_oid = der_wrap(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01],
    );
    let encap_content = der_wrap(0x30, &pkcs7_data_oid);
    let certs_block = der_wrap(0xa0, cert_der);

    let mut ias = Vec::with_capacity(issuer_full.len() + serial_full.len());
    ias.extend_from_slice(issuer_full);
    ias.extend_from_slice(serial_full);
    let issuer_and_serial = der_wrap(0x30, &ias);

    let ec_sig_alg = der_wrap(0x30, &der_wrap(0x06, OID_ECDSA_WITH_SHA256));
    let mut signer_info_body = Vec::new();
    signer_info_body.extend_from_slice(&der_integer_unsigned(&[1]));
    signer_info_body.extend_from_slice(&issuer_and_serial);
    signer_info_body.extend_from_slice(&sha256_alg_id);
    signer_info_body.extend_from_slice(&ec_sig_alg);
    signer_info_body.extend_from_slice(&der_wrap(0x04, &sig_bytes));
    let signer_infos = der_wrap(0x31, &der_wrap(0x30, &signer_info_body));

    let mut sd_body = Vec::new();
    sd_body.extend_from_slice(&der_integer_unsigned(&[1]));
    sd_body.extend_from_slice(&digest_algs);
    sd_body.extend_from_slice(&encap_content);
    sd_body.extend_from_slice(&certs_block);
    sd_body.extend_from_slice(&signer_infos);
    let signed_data = der_wrap(0x30, &sd_body);

    let pkcs7_signed_data_oid = der_wrap(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02],
    );
    let mut ci_body = Vec::new();
    ci_body.extend_from_slice(&pkcs7_signed_data_oid);
    ci_body.extend_from_slice(&der_wrap(0xa0, &signed_data));
    Ok(der_wrap(0x30, &ci_body))
}

fn curve_from_oid(oid: &[u8]) -> Result<EcCurve, ContainerError> {
    if oid == OID_PRIME256V1 {
        Ok(EcCurve::P256)
    } else if oid == OID_SECP384R1 {
        Ok(EcCurve::P384)
    } else {
        Err(ContainerError::InvalidArchive(
            "unsupported EC curve OID (supported: P-256 / P-384)".into(),
        ))
    }
}

fn hex_big(s: &str) -> BigUint {
    let mut bytes = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0]);
        let lo = hex_nibble(pair[1]);
        bytes.push((hi << 4) | lo);
    }
    BigUint::from_be_bytes(&bytes)
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::parse_x509_der;

    #[test]
    fn ecdsa_p256_and_p384_keygen_sign_verify_pkcs8_and_cert_roundtrip() {
        for (curve, hash_alg) in [
            (EcCurve::P256, RsaHashAlg::Sha256),
            (EcCurve::P384, RsaHashAlg::Sha512),
        ] {
            let key = EcPrivateKey::generate(curve).expect("generate EC key");
            let pkcs8 = key.to_pkcs8_der();
            let reloaded = EcPrivateKey::from_der(&pkcs8).expect("reload PKCS#8 EC key");
            assert_eq!(reloaded.d, key.d);
            assert_eq!(reloaded.pub_x, key.pub_x);
            assert_eq!(reloaded.pub_y, key.pub_y);

            let cert_der = key
                .build_self_signed_x509_der("FE ECDSA Signer")
                .expect("build EC X.509 cert");
            let parsed = parse_x509_der(&cert_der).expect("parse EC cert");
            assert!(parsed.subject.contains("FE ECDSA Signer"));

            let (extracted_curve, pub_sec1) =
                extract_ec_pubkey_from_cert_der(&cert_der).expect("extract EC pubkey");
            assert_eq!(extracted_curve, curve);

            let msg = b"FE APK Signature Scheme v2 ECDSA signed_data";
            let sig = key.sign_der(msg, hash_alg).expect("ECDSA sign");
            assert!(verify_ecdsa_der(curve, &pub_sec1, &sig, msg, hash_alg));
            assert!(!verify_ecdsa_der(
                curve,
                &pub_sec1,
                &sig,
                b"tampered",
                hash_alg
            ));
        }
    }
}
