use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Serialize, Deserialize)]
pub struct ImportPayload {
    pub v: u32,
    pub vault: String,
    pub device: String,
    pub token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_url: Option<String>,
}

pub struct GeneratedToken {
    pub import_uri: String,
    pub token: String,
    pub token_sha256: [u8; 32],
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| format!("failed to read OS randomness: {e}"))?;
    Ok(buf)
}

pub fn new_uuid_v4() -> Result<String, String> {
    let mut b = random_bytes::<16>()?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{}-{}-{}-{}-{}",
        hex_encode(&b[0..4]),
        hex_encode(&b[4..6]),
        hex_encode(&b[6..8]),
        hex_encode(&b[8..10]),
        hex_encode(&b[10..16]),
    ))
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_sha256_hex(input: &str) -> Result<[u8; 32], String> {
    let bytes = input.as_bytes();
    if bytes.len() != 64 {
        return Err(format!(
            "expected 64 hex characters for SHA-256, got {}",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte: 0x{b:02x}")),
    }
}

pub fn generate_device_token(
    vault: &str,
    device: &str,
    server_url: Option<String>,
    local_url: Option<String>,
) -> Result<GeneratedToken, String> {
    if vault.trim().is_empty() || vault.chars().any(|c| c.is_control()) {
        return Err("vault id must be non-empty and contain no control characters".into());
    }
    if device.trim().is_empty() || device.chars().any(|c| c.is_control()) {
        return Err("device name must be non-empty and contain no control characters".into());
    }

    let raw = random_bytes::<32>()?;
    let token = URL_SAFE_NO_PAD.encode(raw);
    let token_sha256 = sha256_bytes(token.as_bytes());

    let payload = ImportPayload {
        v: 1,
        vault: vault.to_string(),
        device: device.to_string(),
        token,
        server_url,
        local_url,
    };
    let json = serde_json::to_vec(&payload)
        .map_err(|e| format!("failed to serialize import payload: {e}"))?;
    let import_uri = format!("plainsync://import#{}", URL_SAFE_NO_PAD.encode(json));

    Ok(GeneratedToken {
        import_uri,
        token: payload.token,
        token_sha256,
    })
}

/// Selects the IPv4 source address without sending any UDP packets.
pub fn lan_url(listen_addr: std::net::SocketAddr) -> Result<String, String> {
    let detect = || -> std::io::Result<std::net::SocketAddr> {
        let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        socket.connect("192.0.2.1:80")?;
        socket.local_addr()
    };
    let addr = detect().map_err(|e| format!("cannot detect a LAN IPv4 address: {e}"))?;
    Ok(format!("http://{}:{}", addr.ip(), listen_addr.port()))
}

pub fn import_qr(uri: &str) -> Result<qrcode::QrCode, String> {
    qrcode::QrCode::with_error_correction_level(uri, qrcode::EcLevel::L)
        .map_err(|e| format!("cannot make an import QR code: {e}"))
}
