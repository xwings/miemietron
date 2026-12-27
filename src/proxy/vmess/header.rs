//! VMess AEAD request header encoding (alterId = 0).
//!
//! mihomo compat: github.com/metacubex/sing-vmess client.go, protocol.go, kdf.go.
//!
//! The VMess AEAD header format replaces the legacy AES-128-CFB header with
//! an authenticated construction. Wire format (from `sealVMessAEADHeader`):
//! ```text
//! [AuthID: 16 bytes]                       -- AES-ECB(kdf(cmdKey,"AES Auth ID Encryption")[:16], time||rand||crc32)
//! [Header Length AEAD: 2 + 16 bytes]       -- AES-128-GCM, AAD = AuthID
//! [Connection Nonce: 8 bytes]              -- random, part of the header KDF path
//! [Header Payload AEAD: N + 16 bytes]      -- AES-128-GCM, AAD = AuthID
//! ```
//!
//! The header payload plaintext (from `conn.go sendRequest`) is:
//! ```text
//! [Version: 1 byte = 1]
//! [Request Body IV: 16 bytes random]
//! [Request Body Key: 16 bytes random]
//! [Response Auth V: 1 byte random]
//! [Option: 1 byte, see `options`]
//! [Padding<<4 | Security: 1 byte]
//! [Reserved: 1 byte = 0]
//! [Command: 1 byte, 1 = TCP, 2 = UDP, 3 = mux, which has no port and address]
//! [Port: 2 bytes big-endian]
//! [Address type: 1 = IPv4, 2 = Domain, 3 = IPv6]
//! [Address: variable]
//! [Padding: P random bytes]
//! [F: 4 bytes FNV1a-32 of above plaintext]
//! ```

use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit};
use aes_gcm::aead::Aead;
use aes_gcm::{Aes128Gcm, Nonce};
use hmac::Mac as HmacMac;
use md5::{Digest as _, Md5};
use rand::Rng;
use sha2::Sha256;
use std::time::UNIX_EPOCH;

type HmacSha256 = hmac::Hmac<Sha256>;

use crate::common::addr::Address;
use crate::proxy::Unsupported;

/// VMess protocol version embedded in the header.
const VMESS_HEADER_VERSION: u8 = 1;

/// VMess command types.
pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x02;
/// A mux stream, here with a single session of datagrams.
pub const CMD_MUX: u8 = 0x03;

/// What the chunks of both directions look like, see `super::crypto`.
pub const OPT_CHUNK_STREAM: u8 = 0x01;
pub const OPT_CHUNK_MASKING: u8 = 0x04;
pub const OPT_GLOBAL_PADDING: u8 = 0x08;
pub const OPT_AUTHENTICATED_LENGTH: u8 = 0x10;

/// The options of a request. `extra` are those a config may ask for.
///
/// mihomo compat: client.go dialRaw.
fn options(cmd: u8, security: VmessSecurity, extra: u8) -> u8 {
    match security {
        // Datagrams have to be told apart, encrypted or not.
        VmessSecurity::None if cmd == CMD_UDP => OPT_CHUNK_STREAM,
        VmessSecurity::None => 0,
        _ => OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | extra,
    }
}

/// cmdKey magic suffix (user.go newID).
/// mihomo compat: cmdKey = MD5(uuid.Bytes() || this-magic-string).
const CMD_KEY_MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

// KDF salt constants (header.go). Note the underscores in the `_Length`
// variants — these are the exact bytes mihomo feeds the KDF.
const KDF_SALT_AUTH_ID_ENCRYPTION: &[u8] = b"AES Auth ID Encryption";
const KDF_SALT_VMESS_AEAD_KDF: &[u8] = b"VMess AEAD KDF";
const KDF_SALT_HEADER_PAYLOAD_KEY: &[u8] = b"VMess Header AEAD Key";
const KDF_SALT_HEADER_PAYLOAD_IV: &[u8] = b"VMess Header AEAD Nonce";
const KDF_SALT_HEADER_PAYLOAD_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const KDF_SALT_HEADER_PAYLOAD_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";

// AEAD response-header salt constants (conn.go recvResponse).
const KDF_SALT_RESP_HEADER_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const KDF_SALT_RESP_HEADER_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const KDF_SALT_RESP_HEADER_KEY: &[u8] = b"AEAD Resp Header Key";
const KDF_SALT_RESP_HEADER_IV: &[u8] = b"AEAD Resp Header IV";

/// Response-header AEAD parameters (all AES-128-GCM, fixed nonces, no AAD).
///
/// mihomo compat: `conn.go recvResponse` derives these from `respBodyKey` /
/// `respBodyIV` (which are `SHA256(reqBodyKey)[:16]` / `SHA256(reqBodyIV)[:16]`).
/// The response header cipher is ALWAYS AES-128-GCM, independent of the body
/// `security`.
pub struct RespHeaderKeys {
    pub len_key: [u8; 16],
    pub len_iv: [u8; 12],
    pub payload_key: [u8; 16],
    pub payload_iv: [u8; 12],
}

/// Derive the AEAD response-header keys from the response body key/IV.
pub fn resp_header_keys(resp_body_key: &[u8; 16], resp_body_iv: &[u8; 16]) -> RespHeaderKeys {
    fn nonce12(key: &[u8; 16], salt: &[u8]) -> [u8; 12] {
        let out = kdf(key, &[salt]);
        let mut a = [0u8; 12];
        a.copy_from_slice(&out[..12]);
        a
    }
    RespHeaderKeys {
        len_key: kdf_16(resp_body_key, KDF_SALT_RESP_HEADER_LEN_KEY),
        len_iv: nonce12(resp_body_iv, KDF_SALT_RESP_HEADER_LEN_IV),
        payload_key: kdf_16(resp_body_key, KDF_SALT_RESP_HEADER_KEY),
        payload_iv: nonce12(resp_body_iv, KDF_SALT_RESP_HEADER_IV),
    }
}

/// `SHA256(x)[..16]` — used to derive response body key/IV from the request
/// body key/IV in AEAD mode (conn.go newConn).
pub fn sha256_16(x: &[u8; 16]) -> [u8; 16] {
    use sha2::Digest as _;
    let mut h = Sha256::new();
    h.update(x);
    let out = h.finalize();
    let mut r = [0u8; 16];
    r.copy_from_slice(&out[..16]);
    r
}

/// Security types (low 4 bits of the security byte, vmess.go).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessSecurity {
    Aes128Gcm = 3,
    Chacha20Poly1305 = 4,
    None = 5,
}

impl VmessSecurity {
    /// Parse from config string.
    ///
    /// mihomo compat: client.go NewClient. "auto" is CHACHA20POLY1305 on most
    /// arches but AES128GCM on amd64/arm64/s390x. Our targets are x86_64 and
    /// aarch64, so it is always AES-128-GCM. The legacy `aes-128-cfb` is not
    /// implemented.
    pub fn from_config(cipher: &str) -> anyhow::Result<Self> {
        Ok(match cipher.to_lowercase().as_str() {
            "auto" | "aes-128-gcm" => VmessSecurity::Aes128Gcm,
            "chacha20-poly1305" => VmessSecurity::Chacha20Poly1305,
            "none" | "zero" => VmessSecurity::None,
            "aes-128-cfb" => {
                let reason = format!("vmess: unsupported security type: {cipher}");
                anyhow::bail!(Unsupported(reason))
            }
            _ => anyhow::bail!("vmess: unsupported security type: {cipher}"),
        })
    }
}

/// The result of encoding a VMess AEAD request header.
pub struct VmessHeaderResult {
    /// Encoded header bytes to send over the wire.
    pub header_bytes: Vec<u8>,
    /// Body encryption key (16 bytes).
    pub body_key: [u8; 16],
    /// Body encryption IV (16 bytes).
    pub body_iv: [u8; 16],
    /// Response authentication byte (V).
    pub response_auth: u8,
    /// Security method.
    pub security: VmessSecurity,
    /// `OPT_*`.
    pub options: u8,
}

/// mihomo's nested-HMAC KDF (header.go `kdf` + `hMacCreator`).
///
/// The innermost HMAC is keyed with "VMess AEAD KDF" over SHA-256. Each path
/// element becomes the key of an *outer* HMAC whose hash function is the
/// *inner* HMAC created so far. The final `key` is written into the outermost
/// HMAC. This is NOT a sequential chain of `HMAC(prev, path)`.
///
/// Go's `hmac.New(h.parent.Create, h.value)` uses the parent HMAC as the
/// block-hash constructor. Because generic recursion over the `Mac` trait is
/// awkward in Rust, we implement the HMAC nesting directly (textbook
/// ipad/opad construction) so the byte output is identical.
fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    // Chain of keys from innermost ("VMess AEAD KDF") outward.
    let mut keys: Vec<&[u8]> = Vec::with_capacity(path.len() + 1);
    keys.push(KDF_SALT_VMESS_AEAD_KDF);
    keys.extend_from_slice(path);
    nested_hmac(&keys, key)
}

/// Evaluate the nested HMAC. `keys[0]` is the innermost SHA-256 HMAC key;
/// `keys[len-1]` is the outermost. `message` is fed to the outermost HMAC.
///
/// HMAC with key K over hash function h(x):
///   h((K0 ^ opad) || h((K0 ^ ipad) || message))
/// where h for layer 0 is SHA-256, and for deeper layers is the HMAC formed by
/// the remaining inner keys. Every layer's block size is 64 (SHA-256's), which
/// is what Go's `hmac.Hash.BlockSize()` reports transitively.
fn nested_hmac(keys: &[&[u8]], message: &[u8]) -> [u8; 32] {
    if keys.len() == 1 {
        let mut mac = <HmacSha256 as HmacMac>::new_from_slice(keys[0])
            .expect("HMAC-SHA256 accepts any key length");
        mac.update(message);
        let out = mac.finalize().into_bytes();
        let mut r = [0u8; 32];
        r.copy_from_slice(&out);
        return r;
    }

    const BLOCK: usize = 64;
    let inner_keys = &keys[..keys.len() - 1];
    let key = keys[keys.len() - 1];

    // K0: hash an over-long key through the inner hash function; else zero-pad.
    let mut k0 = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = nested_hmac(inner_keys, key);
        k0[..hashed.len()].copy_from_slice(&hashed);
    } else {
        k0[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k0[i];
        opad[i] ^= k0[i];
    }

    let mut inner_msg = Vec::with_capacity(BLOCK + message.len());
    inner_msg.extend_from_slice(&ipad);
    inner_msg.extend_from_slice(message);
    let inner = nested_hmac(inner_keys, &inner_msg);

    let mut outer_msg = Vec::with_capacity(BLOCK + inner.len());
    outer_msg.extend_from_slice(&opad);
    outer_msg.extend_from_slice(&inner);
    nested_hmac(inner_keys, &outer_msg)
}

/// The first 16 bytes of [`kdf`] with a single path element.
pub fn kdf_16(key: &[u8; 16], salt: &[u8]) -> [u8; 16] {
    let mut out = [0; 16];
    out.copy_from_slice(&kdf(key, &[salt])[..16]);
    out
}

/// Compute the VMess cmdKey: `MD5(uuid || magic-suffix)` (user.go newID).
fn cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(uuid);
    hasher.update(CMD_KEY_MAGIC);
    let result = hasher.finalize();
    let mut k = [0u8; 16];
    k.copy_from_slice(&result);
    k
}

/// CRC32 (IEEE, reflected) — matches Go's `hash/crc32.ChecksumIEEE`.
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Create the 16-byte AuthID (header.go `createAuthID`).
///
/// buf = BE(time_i64) || rand(4) || BE(crc32_ieee(time||rand)); then
/// AES-ECB-encrypt one block with key = kdf(cmdKey, "AES Auth ID Encryption")[:16].
fn create_auth_id(cmd_key: &[u8; 16], time: i64) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&time.to_be_bytes());
    rand::thread_rng().fill(&mut buf[8..12]);
    let crc = crc32_ieee(&buf[..12]);
    buf[12..16].copy_from_slice(&crc.to_be_bytes());

    let key = kdf(cmd_key, &[KDF_SALT_AUTH_ID_ENCRYPTION]);
    let cipher = aes::Aes128::new_from_slice(&key[..16]).expect("AES-128 key length is valid");
    let mut block = aes::Block::clone_from_slice(&buf);
    cipher.encrypt_block(&mut block);
    let mut result = [0u8; 16];
    result.copy_from_slice(&block);
    result
}

/// FNV1a-32 hash.
fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &byte in data {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// The VMess address header is `port (BE u16) || atyp || addr` (conn.go) —
/// the same framing VLESS uses.
use crate::common::addr::encode_vmess as encode_address;

/// Seal the plaintext header into the AEAD wire format (header.go
/// `sealVMessAEADHeader`).
fn seal_vmess_aead_header(cmd_key: &[u8; 16], data: &[u8], time: i64) -> Vec<u8> {
    let auth_id = create_auth_id(cmd_key, time);

    let mut connection_nonce = [0u8; 8];
    rand::thread_rng().fill(&mut connection_nonce);

    let len_be = (data.len() as u16).to_be_bytes();

    // Header Length AEAD.
    let length_key = {
        let k = kdf(
            cmd_key,
            &[KDF_SALT_HEADER_PAYLOAD_LEN_KEY, &auth_id, &connection_nonce],
        );
        let mut key = [0u8; 16];
        key.copy_from_slice(&k[..16]);
        key
    };
    let length_nonce = {
        let k = kdf(
            cmd_key,
            &[KDF_SALT_HEADER_PAYLOAD_LEN_IV, &auth_id, &connection_nonce],
        );
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&k[..12]);
        nonce
    };
    let encrypted_length = Aes128Gcm::new_from_slice(&length_key)
        .expect("AES-128-GCM key length is valid")
        .encrypt(
            Nonce::from_slice(&length_nonce),
            aes_gcm::aead::Payload {
                msg: &len_be,
                aad: &auth_id,
            },
        )
        .expect("AES-128-GCM encryption should not fail");

    // Header Payload AEAD.
    let payload_key = {
        let k = kdf(
            cmd_key,
            &[KDF_SALT_HEADER_PAYLOAD_KEY, &auth_id, &connection_nonce],
        );
        let mut key = [0u8; 16];
        key.copy_from_slice(&k[..16]);
        key
    };
    let payload_nonce = {
        let k = kdf(
            cmd_key,
            &[KDF_SALT_HEADER_PAYLOAD_IV, &auth_id, &connection_nonce],
        );
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&k[..12]);
        nonce
    };
    let encrypted_payload = Aes128Gcm::new_from_slice(&payload_key)
        .expect("AES-128-GCM key length is valid")
        .encrypt(
            Nonce::from_slice(&payload_nonce),
            aes_gcm::aead::Payload {
                msg: data,
                aad: &auth_id,
            },
        )
        .expect("AES-128-GCM encryption should not fail");

    // outputBuffer: authID || encrypted_length || connection_nonce || encrypted_payload
    let mut wire = Vec::with_capacity(16 + encrypted_length.len() + 8 + encrypted_payload.len());
    wire.extend_from_slice(&auth_id);
    wire.extend_from_slice(&encrypted_length);
    wire.extend_from_slice(&connection_nonce);
    wire.extend_from_slice(&encrypted_payload);
    wire
}

/// Encode a VMess AEAD request header (alterId=0). Ports `conn.go sendRequest`
/// (AEAD branch) + `sealVMessAEADHeader`. A mux stream has no `target`.
/// `extra_options` are `OPT_GLOBAL_PADDING` and `OPT_AUTHENTICATED_LENGTH`.
pub fn encode_request_header(
    uuid: &[u8; 16],
    cmd: u8,
    security: VmessSecurity,
    extra_options: u8,
    target: Option<&Address>,
) -> VmessHeaderResult {
    let mut rng = rand::thread_rng();

    // mihomo compat: `vmess.ClientWithTimeFunc(ntp.Now)` (vmess.go).
    let timestamp = crate::ntp::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    // newConn: randBytes[33] -> reqBodyIV(16) reqBodyKey(16) respV(1).
    let mut body_iv = [0u8; 16];
    let mut body_key = [0u8; 16];
    rng.fill(&mut body_iv);
    rng.fill(&mut body_key);
    let response_auth: u8 = rng.gen();

    // Padding P = randv2.IntN(16), 0..15.
    let padding_len: u8 = (rng.gen::<u8>()) % 16;
    let security_byte = (padding_len << 4) | (security as u8);

    let addr_bytes = target.map(encode_address).unwrap_or_default();
    let options = options(cmd, security, extra_options);

    // Plaintext header (conn.go sendRequest, buf before AEAD sealing).
    let mut header_plaintext = Vec::with_capacity(
        1 + 16 + 16 + 1 + 1 + 1 + 1 + 1 + addr_bytes.len() + padding_len as usize + 4,
    );
    header_plaintext.push(VMESS_HEADER_VERSION);
    header_plaintext.extend_from_slice(&body_iv);
    header_plaintext.extend_from_slice(&body_key);
    header_plaintext.push(response_auth);
    header_plaintext.push(options);
    header_plaintext.push(security_byte);
    header_plaintext.push(0x00); // reserved
    header_plaintext.push(cmd);
    header_plaintext.extend_from_slice(&addr_bytes);
    if padding_len > 0 {
        let mut padding = vec![0u8; padding_len as usize];
        rng.fill(&mut padding[..]);
        header_plaintext.extend_from_slice(&padding);
    }
    let checksum = fnv1a32(&header_plaintext);
    header_plaintext.extend_from_slice(&checksum.to_be_bytes());

    let ckey = cmd_key(uuid);
    let wire = seal_vmess_aead_header(&ckey, &header_plaintext, timestamp);

    VmessHeaderResult {
        header_bytes: wire,
        body_key,
        body_iv,
        response_auth,
        security,
        options,
    }
}

#[cfg(test)]
pub mod test_support {
    use super::*;
    use crate::common::addr::decode_vmess;

    /// What a server learns from the request that `sent` begins with: the
    /// request itself, its command and its destination.
    ///
    /// mihomo compat: github.com/metacubex/sing-vmess service.go NewConnection.
    pub fn open_request(uuid: &[u8; 16], sent: &[u8]) -> (VmessHeaderResult, u8, Option<Address>) {
        let command_key = cmd_key(uuid);
        let (auth_id, rest) = sent.split_at(16);
        let (length, rest) = rest.split_at(2 + 16);
        let (nonce, rest) = rest.split_at(8);
        let open = |key_salt, iv_salt, sealed| {
            let key = kdf(&command_key, &[key_salt, auth_id, nonce]);
            let iv = kdf(&command_key, &[iv_salt, auth_id, nonce]);
            let payload = aes_gcm::aead::Payload {
                msg: sealed,
                aad: auth_id,
            };
            let cipher = Aes128Gcm::new_from_slice(&key[..16]).unwrap();
            cipher.decrypt(Nonce::from_slice(&iv[..12]), payload)
        };
        let length = open(
            KDF_SALT_HEADER_PAYLOAD_LEN_KEY,
            KDF_SALT_HEADER_PAYLOAD_LEN_IV,
            length,
        );
        let length = usize::from(u16::from_be_bytes(length.unwrap().try_into().unwrap())) + 16;
        let header = open(
            KDF_SALT_HEADER_PAYLOAD_KEY,
            KDF_SALT_HEADER_PAYLOAD_IV,
            &rest[..length],
        );
        let header = header.unwrap();
        let (header, checksum) = header.split_at(header.len() - 4);
        assert_eq!(checksum, fnv1a32(header).to_be_bytes());
        let header = &header[..header.len() - usize::from(header[35] >> 4)];
        assert_eq!((header[0], header[36]), (VMESS_HEADER_VERSION, 0));
        let destination = decode_vmess(&header[38..]);
        let address = destination.as_ref().map(encode_address).unwrap_or_default();
        assert_eq!(header[38..], address, "only the padding comes after it");
        let request = VmessHeaderResult {
            header_bytes: sent[..16 + 18 + 8 + length].to_vec(),
            body_iv: header[1..17].try_into().unwrap(),
            body_key: header[17..33].try_into().unwrap(),
            response_auth: header[33],
            options: header[34],
            security: match header[35] & 15 {
                3 => VmessSecurity::Aes128Gcm,
                4 => VmessSecurity::Chacha20Poly1305,
                security => {
                    assert_eq!(security, 5);
                    VmessSecurity::None
                }
            },
        };
        (request, header[37], destination)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::open_request;
    use super::*;

    /// Hardcoded regression vectors produced by an INDEPENDENT Python
    /// implementation of V2Ray/mihomo's nested-HMAC KDF (recursive HMAC where
    /// each layer's hash function is the layer below, innermost = HMAC-SHA256
    /// keyed by "VMess AEAD KDF"). If the Rust KDF drifts, these break.
    #[test]
    fn kdf_independent_vectors() {
        assert_eq!(
            hex::encode(kdf(b"Demo Key for Auth ID Test", &[b"Demo Path"])),
            "fc8821dc540905b50ada1ee7de7913d948c1428e77a9883a3fec71a5c855e4a4"
        );
        assert_eq!(
            hex::encode(kdf(
                b"cmdkey-16-bytes!",
                &[
                    b"VMess Header AEAD Key_Length",
                    b"authid--16bytes!",
                    b"nonce8!!"
                ]
            )),
            "ab06f85012cddc426f0cb3e1e8f7f1eef7b81fd328281046a229255019c09e9b"
        );
        assert_eq!(
            hex::encode(kdf(b"respBodyKey-16by", &[])),
            "8084c2b37071ad062355e7ac9f2b9fcfbd7ce33ebae209d75398e05d2ec93622"
        );
    }

    /// mihomo compat: header.go createAuthID. The recorded one is what
    /// testdata/mihomo.txt begins with.
    #[test]
    fn the_auth_id_has_the_time_and_a_checksum() {
        use aes::cipher::BlockDecrypt;
        let uuid = b"\x11\x11\x11\x11\x22\x22\x33\x33\x44\x44\x55\x55\x55\x55\x55\x55";
        let command_key = cmd_key(uuid);
        let time = 1_699_999_999;
        let ours = create_auth_id(&command_key, time);
        let recorded = hex::decode("de6fac23214807caa328140322ec3350").unwrap();
        for (auth_id, time) in [(&ours[..], time), (&recorded, 1_798_218_450)] {
            let key = kdf(&command_key, &[KDF_SALT_AUTH_ID_ENCRYPTION]);
            let cipher = aes::Aes128::new_from_slice(&key[..16]).unwrap();
            let mut block = aes::Block::clone_from_slice(auth_id);
            cipher.decrypt_block(&mut block);
            let checksum = crc32_ieee(&block[..12]).to_be_bytes();
            assert_eq!(block[..8], time.to_be_bytes(), "{time}");
            assert_eq!(block[12..], checksum, "{time}");
        }
    }

    #[test]
    fn a_server_understands_the_request() {
        let uuid = [0x11; 16];
        let destinations = [
            Address::domain("example.com", 443),
            Address::ip("1.2.3.4:80".parse().unwrap()),
            Address::ip("[2001:db8::7]:53".parse().unwrap()),
        ];
        let requests = destinations.map(|to| (CMD_TCP, Some(to)));
        // A mux stream has no destination. The length of the padding is random.
        for (cmd, target) in requests
            .into_iter()
            .chain((0..200).map(|_| (CMD_MUX, None)))
        {
            let security = VmessSecurity::Chacha20Poly1305;
            let sent = encode_request_header(&uuid, cmd, security, 0, target.as_ref());
            let (read, read_cmd, destination) = open_request(&uuid, &sent.header_bytes);
            assert_eq!(read.header_bytes, sent.header_bytes);
            assert_eq!((read.body_key, read.body_iv), (sent.body_key, sent.body_iv));
            assert_eq!(read.response_auth, sent.response_auth);
            assert_eq!((read.security, read.options), (security, 5));
            assert_eq!((read_cmd, destination), (cmd, target));
        }
    }

    #[test]
    fn security_from_config() {
        for (cipher, security) in [
            ("auto", VmessSecurity::Aes128Gcm),
            ("AES-128-GCM", VmessSecurity::Aes128Gcm),
            ("chacha20-poly1305", VmessSecurity::Chacha20Poly1305),
            ("none", VmessSecurity::None),
            ("zero", VmessSecurity::None),
        ] {
            assert_eq!(VmessSecurity::from_config(cipher).unwrap(), security);
        }
        for unknown in ["aes-128-cfb", "something-random", ""] {
            assert!(VmessSecurity::from_config(unknown).is_err());
        }
    }

    /// mihomo compat: github.com/metacubex/sing-vmess client.go dialRaw.
    #[test]
    fn the_options_go_with_the_cipher_and_the_command() {
        let extra = OPT_GLOBAL_PADDING | OPT_AUTHENTICATED_LENGTH;
        for (cmd, unencrypted) in [(CMD_TCP, 0), (CMD_UDP, 1), (CMD_MUX, 0)] {
            assert_eq!(options(cmd, VmessSecurity::None, extra), unencrypted);
            assert_eq!(options(cmd, VmessSecurity::Aes128Gcm, 0), 5);
            assert_eq!(options(cmd, VmessSecurity::Chacha20Poly1305, extra), 0x1d);
        }
    }
}
