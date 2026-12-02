use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::{Rng, RngExt};
use regex::Regex;
use tokio::net::UdpSocket;

#[derive(Debug, Clone)]
pub struct AetherNoizeConfig {
    pub i1: Option<String>,
    pub i2: Option<String>,
    pub i3: Option<String>,
    pub i4: Option<String>,
    pub i5: Option<String>,
    pub jc: usize,
    pub jc_before_hs: usize,
    pub jc_after_i1: usize,
    pub jc_after_hs: usize,
    pub jmin: usize,
    pub jmax: usize,
    pub junk_interval: Duration,
    pub handshake_delay: Duration,
    pub allow_zero_size: bool,
}

impl AetherNoizeConfig {
    pub fn off() -> Self {
        Self {
            i1: None,
            i2: None,
            i3: None,
            i4: None,
            i5: None,
            jc: 0,
            jc_before_hs: 0,
            jc_after_i1: 0,
            jc_after_hs: 0,
            jmin: 0,
            jmax: 0,
            junk_interval: Duration::ZERO,
            handshake_delay: Duration::ZERO,
            allow_zero_size: false,
        }
    }

    pub fn light() -> Self {
        Self {
            i1: Some("<b 0d0a0d0a><t><r 20-32>".to_string()),
            i2: Some("<rc 24-48>".to_string()),
            i3: None,
            i4: None,
            i5: None,
            jc: 4,
            jc_before_hs: 2,
            jc_after_i1: 1,
            jc_after_hs: 1,
            jmin: 48,
            jmax: 190,
            junk_interval: Duration::from_millis(3),
            handshake_delay: Duration::from_millis(5),
            allow_zero_size: false,
        }
    }

    pub fn balanced() -> Self {
        Self {
            i1: Some("<b 0d0a0d0a><t><rc 20-40>".to_string()),
            i2: Some("<b 504f5354><rd 10-20><rc 20-30>".to_string()),
            i3: Some("<r 30-50>".to_string()),
            i4: None,
            i5: None,
            jc: 6,
            jc_before_hs: 3,
            jc_after_i1: 2,
            jc_after_hs: 1,
            jmin: 64,
            jmax: 256,
            junk_interval: Duration::from_millis(2),
            handshake_delay: Duration::from_millis(8),
            allow_zero_size: false,
        }
    }

    pub fn aggressive() -> Self {
        Self {
            i1: Some("<b 0d0a0d0a><t><rc 40-64>".to_string()),
            i2: Some("<b 504f5354><t><rd 15-30><rc 30-50>".to_string()),
            i3: Some("<b 474554><rc 40-60>".to_string()),
            i4: Some("<r 60-100>".to_string()),
            i5: Some("<c><rd 20-40>".to_string()),
            jc: 10,
            jc_before_hs: 4,
            jc_after_i1: 3,
            jc_after_hs: 3,
            jmin: 80,
            jmax: 384,
            junk_interval: Duration::from_millis(1),
            handshake_delay: Duration::from_millis(12),
            allow_zero_size: false,
        }
    }

    pub fn quickcdnjscloudflarecom() -> Self {
        Self {
            i1: Some("<b 0xc000000001082760f7e85241628603c222a3404f6423e8f59d4d87216816952c86b076a50a9c08731a2b5de917e37e5f8d1653631c0b8230ce5346f614dd13e94408a448ccc5579cf063915b2fb7d12d00488d11d95a1e6d364c45a7fdb8d2159277c7447f82276b69a0640a7106dc3e229d0f8508120e352a4d6ad043f36cbca23fddbf37c7ee4e9b5b36c5b68bfd8907ec215324d5f690d92d5f48987ce9e685125a1032091de7be3f703a0038031e524bad8b3518fbe8846cc80296e7f862ba7fdfbf5d4bd42d09155831a733a7f206348b178fa7c7d64d031a32d0ceddc4d00e274811062dee1bbf419d67af287384da22bf5c6213f2a69b6247b6a21807de9b1a81cb5583b0a18c2be5e49fd9be6ec9eec58dba2ba5afd5dd8dc89bc8fd323258df11699b82287ceb84e9f8ae418895793c8055d491e980ce9f09bb1c33d6591d61260c8ebc41f72a412d98fecbc5d82d11eaab0846111103c34cce7295f935dd1fdbe002a83eb3b0f2c35cc390ca51435aaaf3e52ef2eddb39c07070d89c8d21f10f42555889f53917655fb63ad33032622c78390b79516d02894809cccdf8db8e6fa66843ec04c7f7b1de06296951f8aab81a65ec6c6e7aecabd1e5564cb3cbc60f1a51eaf0b90da098edc1394bd1c87a09776def9793a1aaa4c541d446006f54487ff2423fcef43cc12d366682040617ba7e6b82cfb367b610a1f39d14d5c327ef4ce653a7c910c7bd7621b60c5e2de7530567203363e0ecdf08f37b4a45ce58df810b7e56f1206a3589069d6cdd8a2775e694ac601bce4e4e3fb573cd5ab9bbe72c65caec3325218b3ddf25e1701a1d8834d446903ee568a68ef5b48f83a67ba054da7672e075b6b50a416563a138bdc59f6d3510e4e0dea4020534ecd6c33a313210ba51570fbf2742b687d763397af72031028b160660bcd9c2ac8c3b7ae9cdd1f409ca200505f90b91b2927363a0895eed7f082f610af333f388bb9c117bcc4ea7acd63988eafdbbcc27be723bfa0b86bba9a11109947f580b17b47288368270cc4caed1a519a94ce0c85636f540b76076b30fbeab0e5722e79770b0db8f72fcbdbbc3a4b8a56b9155628e4607d66110d8a8d6b9e651cda153b0d0342d63770319f45ba91869e247df9a3e6ab8278445c81748f60ed2771c1e74ef042324b9af5b2492a9962b5edc2d5912b9fa50cef96ef3669d76f64c69489d046a9a111e1d2605de652c063efed6c38590a251c0f8be3abcba0b4f9281f6190d24de0df17746d36ba1f6304a88934a3b178ea3779fa3106cf24f413ab0e17a26d5af6cfb7dc55e3e0067f078a54cf3ccb4bd216515f4145beb10ae994b9e9f6f208ac8d216d22837c19d28249fe0100593e7177e0c1d0afdbcbc67ea88336b431c03ba48cfd6415e42503fdd722a389a9c4fac0948b892659633987af3d9515095563a34d81830b7229c56ffea2948dea3e6b73f7ba3b57bf45039fd47ae0fcd89cfa90bd4ef8ca3cfe61a084b36366d37ccfe0293a1ae5d289bfd4ed6108eb1ac4cf69b502d45a2b0141c9bb15f26e25b1318530d0b6dd2262b5fe913c0be59782161239b5b53727a0f30af977a730024951e8d32761e665ba64468ff0abf39166b6381ddaf0eb7170b916b61c669de324c10243346dd0b0f99ad92a323aa4864ac2ef8b11702fb70fd7d30daefb594f2f9328f9cb6ecc84465f3d437150036ce92d961d9a28ba8d84f5ec13e4945c229106db1a44c607113e9f975bf3f8938bc12d3>".to_string()),
            i2: Some("<b 0xc000000001082760f7e85241628603c222a3404f6423e8f59d4d87216816952c86b076a50a9c08731a2b5de917e37e5f8d1653631c0b8230ce5346f614dd13e94408a448ccc5579cf063915b2fb7d12d00488d11d95a1e6d364c45a7fdb8d2159277c7447f82276b69a0640a7106dc3e229d0f8508120e352a4d6ad043f36cbca23fddbf37c7ee4e9b5b36c5b68bfd8907ec215324d5f690d92d5f48987ce9e685125a1032091de7be3f703a0038031e524bad8b3518fbe8846cc80296e7f862ba7fdfbf5d4bd42d09155831a733a7f206348b178fa7c7d64d031a32d0ceddc4d00e274811062dee1bbf419d67af287384da22bf5c6213f2a69b6247b6a21807de9b1a81cb5583b0a18c2be5e49fd9be6ec9eec58dba2ba5afd5dd8dc89bc8fd323258df11699b82287ceb84e9f8ae418895793c8055d491e980ce9f09bb1c33d6591d61260c8ebc41f72a412d98fecbc5d82d11eaab0846111103c34cce7295f935dd1fdbe002a83eb3b0f2c35cc390ca51435aaaf3e52ef2eddb39c07070d89c8d21f10f42555889f53917655fb63ad33032622c78390b79516d02894809cccdf8db8e6fa66843ec04c7f7b1de06296951f8aab81a65ec6c6e7aecabd1e5564cb3cbc60f1a51eaf0b90da098edc1394bd1c87a09776def9793a1aaa4c541d446006f54487ff2423fcef43cc12d366682040617ba7e6b82cfb367b610a1f39d14d5c327ef4ce653a7c910c7bd7621b60c5e2de7530567203363e0ecdf08f37b4a45ce58df810b7e56f1206a3589069d6cdd8a2775e694ac601bce4e4e3fb573cd5ab9bbe72c65caec3325218b3ddf25e1701a1d8834d446903ee568a68ef5b48f83a67ba054da7672e075b6b50a416563a138bdc59f6d3510e4e0dea4020534ecd6c33a313210ba51570fbf2742b687d763397af72031028b160660bcd9c2ac8c3b7ae9cdd1f409ca200505f90b91b2927363a0895eed7f082f610af333f388bb9c117bcc4ea7acd63988eafdbbcc27be723bfa0b86bba9a11109947f580b17b47288368270cc4caed1a519a94ce0c85636f540b76076b30fbeab0e5722e79770b0db8f72fcbdbbc3a4b8a56b9155628e4607d66110d8a8d6b9e651cda153b0d0342d63770319f45ba91869e247df9a3e6ab8278445c81748f60ed2771c1e74ef042324b9af5b2492a9962b5edc2d5912b9fa50cef96ef3669d76f64c69489d046a9a111e1d2605de652c063efed6c38590a251c0f8be3abcba0b4f9281f6190d24de0df17746d36ba1f6304a88934a3b178ea3779fa3106cf24f413ab0e17a26d5af6cfb7dc55e3e0067f078a54cf3ccb4bd216515f4145beb10ae994b9e9f6f208ac8d216d22837c19d28249fe0100593e7177e0c1d0afdbcbc67ea88336b431c03ba48cfd6415e42503fdd722a389a9c4fac0948b892659633987af3d9515095563a34d81830b7229c56ffea2948dea3e6b73f7ba3b57bf45039fd47ae0fcd89cfa90bd4ef8ca3cfe61a084b36366d37ccfe0293a1ae5d289bfd4ed6108eb1ac4cf69b502d45a2b0141c9bb15f26e25b1318530d0b6dd2262b5fe913c0be59782161239b5b53727a0f30af977a730024951e8d32761e665ba64468ff0abf39166b6381ddaf0eb7170b916b61c669de324c10243346dd0b0f99ad92a323aa4864ac2ef8b11702fb70fd7d30daefb594f2f9328f9cb6ecc84465f3d437150036ce92d961d9a28ba8d84f5ec13e4945c229106db1a44c607113e9f975bf3f8938bc12d3>".to_string()),
            i3: None,
            i4: None,
            i5: None,
            jc: 4,
            jc_before_hs: 2,
            jc_after_i1: 1,
            jc_after_hs: 1,
            jmin: 40,
            jmax: 70,
            junk_interval: Duration::from_millis(3),
            handshake_delay: Duration::from_millis(5),
            allow_zero_size: false,
        }
    }

    pub fn firewall() -> Self {
        Self {
            i1: Some("<b 0d0a0d0a><t><rc 24-44>".to_string()),
            i2: Some("<b 504f5354><c><rd 12-24><rc 24-36>".to_string()),
            i3: Some("<b 474554><r 30-50>".to_string()),
            i4: None,
            i5: None,
            jc: 7,
            jc_before_hs: 3,
            jc_after_i1: 2,
            jc_after_hs: 2,
            jmin: 64,
            jmax: 300,
            junk_interval: Duration::from_millis(2),
            handshake_delay: Duration::from_millis(10),
            allow_zero_size: false,
        }
    }

    pub fn gfw() -> Self {
        Self {
            i1: Some("<b 16030100><c><rc 48-72>".to_string()),
            i2: Some("<b 0d0a0d0a><t><rd 20-40><rc 36-60>".to_string()),
            i3: Some("<b 474554202f20485454502f312e31><rc 40-64>".to_string()),
            i4: Some("<b 504f5354><c><r 64-110>".to_string()),
            i5: Some("<rd 24-48><rc 32-56>".to_string()),
            jc: 12,
            jc_before_hs: 5,
            jc_after_i1: 3,
            jc_after_hs: 4,
            jmin: 96,
            jmax: 420,
            junk_interval: Duration::from_millis(1),
            handshake_delay: Duration::from_millis(16),
            allow_zero_size: true,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.jc > 0 || self.i1.is_some()
    }
}

pub fn from_profile(name: &str) -> AetherNoizeConfig {
    match name.trim().to_ascii_lowercase().as_str() {
        "off" | "none" => AetherNoizeConfig::off(),
        "light" => AetherNoizeConfig::light(),
        "firewall" => AetherNoizeConfig::firewall(),
        "gfw" => AetherNoizeConfig::gfw(),
        "aggressive" | "heavy" => AetherNoizeConfig::aggressive(),
        "quickcdnjscloudflarecom" => AetherNoizeConfig::quickcdnjscloudflarecom(),
        _ => AetherNoizeConfig::balanced(),
    }
}

fn parse_range(data: &str) -> usize {
    let mut parts = data.split('-');
    if let (Some(min_str), Some(max_str)) = (parts.next(), parts.next()) {
        let min: usize = min_str.trim().parse().unwrap_or(0);
        let max: usize = max_str.trim().parse().unwrap_or(0);
        if max > min && min > 0 {
            return rand::rng().random_range(min..=max).min(2048);
        }
    }
    data.trim().parse().unwrap_or(0).min(2048)
}

static CPS_COUNTER: AtomicU32 = AtomicU32::new(1);

pub fn parse_cps(spec: &str) -> Vec<u8> {
    let mut out = Vec::new();

    let tag_regex = {
        static TAG_REGEX: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        TAG_REGEX.get_or_init(|| Regex::new(r"<([a-z]+)\s*([^>]*)>").expect("static tag pattern"))
    };

    for cap in tag_regex.captures_iter(spec) {
        let tag_type = cap.get(1).map_or("", |m| m.as_str());
        let tag_data = cap.get(2).map_or("", |m| m.as_str()).trim();

        match tag_type {
            "b" => {
                let hex_str: String = tag_data.chars().filter(|c| !c.is_whitespace()).collect();
                let clean = hex_str
                    .strip_prefix("0x")
                    .or_else(|| hex_str.strip_prefix("0X"))
                    .unwrap_or(&hex_str);
                if let Ok(decoded) = hex::decode(clean) {
                    out.extend_from_slice(&decoded);
                }
            }
            "t" => {
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0);
                out.extend_from_slice(&ts.to_be_bytes());
            }
            "c" => {
                let counter = CPS_COUNTER.fetch_add(1, Ordering::Relaxed);
                out.extend_from_slice(&counter.to_be_bytes());
            }
            "r" => {
                let len = parse_range(tag_data);
                if len > 0 {
                    let mut r = vec![0u8; len];
                    rand::rng().fill_bytes(&mut r);
                    out.extend_from_slice(&r);
                }
            }
            "rc" => {
                let len = parse_range(tag_data);
                if len > 0 {
                    let chars = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
                    let mut r = vec![0u8; len];
                    for b in r.iter_mut() {
                        *b = chars[rand::rng().random_range(0..chars.len())];
                    }
                    out.extend_from_slice(&r);
                }
            }
            "rd" => {
                let len = parse_range(tag_data);
                if len > 0 {
                    let chars = b"0123456789";
                    let mut r = vec![0u8; len];
                    for b in r.iter_mut() {
                        *b = chars[rand::rng().random_range(0..chars.len())];
                    }
                    out.extend_from_slice(&r);
                }
            }
            _ => {}
        }
    }

    out
}

fn wrap_ikev2(payload: &[u8]) -> Vec<u8> {
    if payload.is_empty() {
        return payload.to_vec();
    }

    let mut initiator_spi = [0u8; 8];
    let mut responder_spi = [0u8; 8];

    if payload.len() >= 8 {
        initiator_spi.copy_from_slice(&payload[..8]);
    } else {
        rand::rng().fill_bytes(&mut initiator_spi);
    }
    rand::rng().fill_bytes(&mut responder_spi);

    let total_length = 28u32 + 24 + payload.len() as u32;
    let sa_payload_length = 24u16 + payload.len() as u16;

    let mut header = Vec::with_capacity(total_length as usize);

    header.extend_from_slice(&initiator_spi);
    header.extend_from_slice(&responder_spi);
    header.push(0x21);
    header.push(0x20);
    header.push(0x22);
    header.push(0x08);
    header.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    header.extend_from_slice(&total_length.to_be_bytes());

    header.push(0x00);
    header.push(0x00);
    header.extend_from_slice(&sa_payload_length.to_be_bytes());

    header.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x14, 0x01, 0x01, 0x00, 0x04, 0x03, 0x00, 0x00, 0x08, 0x01, 0x00, 0x00,
        0x0c, 0x00, 0x00, 0x00, 0x00,
    ]);

    header.extend_from_slice(payload);
    header
}

fn generate_junk(cfg: &AetherNoizeConfig) -> Vec<u8> {
    let (min_size, max_size) = match (cfg.jmin, cfg.jmax) {
        (0, 0) if cfg.allow_zero_size => return vec![],
        (0, 0) => return vec![0x00],
        (min, 0) if !cfg.allow_zero_size => (min.max(1), min.max(1)),
        (min, max) if !cfg.allow_zero_size => (min.max(1), max.max(min)),
        (min, max) => (min, max.max(min)),
    };

    let size = if max_size == min_size {
        min_size
    } else {
        rand::rng().random_range(min_size..=max_size)
    };

    if size == 0 {
        return if cfg.allow_zero_size {
            vec![]
        } else {
            vec![0x00]
        };
    }

    let mut junk = vec![0u8; size];
    rand::rng().fill_bytes(&mut junk);
    junk
}

async fn send_connected(sock: &UdpSocket, pkt: &[u8]) {
    let _ = sock.send(pkt).await;
}

pub async fn apply_obfuscation(sock: &UdpSocket, _peer: SocketAddr, cfg: &AetherNoizeConfig) {
    if !cfg.is_enabled() {
        return;
    }

    if let Some(ref i1) = cfg.i1 {
        let payload = parse_cps(i1);
        if !payload.is_empty() {
            let framed = wrap_ikev2(&payload);
            send_connected(sock, &framed).await;
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    for _ in 0..cfg.jc_after_i1 {
        let junk = generate_junk(cfg);
        send_connected(sock, &junk).await;
        if !cfg.junk_interval.is_zero() {
            tokio::time::sleep(cfg.junk_interval).await;
        }
    }

    for _ in 0..cfg.jc_before_hs {
        let junk = generate_junk(cfg);
        send_connected(sock, &junk).await;
        if !cfg.junk_interval.is_zero() {
            tokio::time::sleep(cfg.junk_interval).await;
        }
    }

    for sig in [&cfg.i2, &cfg.i3, &cfg.i4, &cfg.i5].into_iter().flatten() {
        let pkt = parse_cps(sig);
        if !pkt.is_empty() {
            send_connected(sock, &pkt).await;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    if !cfg.handshake_delay.is_zero() {
        tokio::time::sleep(cfg.handshake_delay).await;
    }
}

pub async fn send_post_handshake_junk(
    sock: &UdpSocket,
    _peer: SocketAddr,
    cfg: &AetherNoizeConfig,
) {
    for _ in 0..cfg.jc_after_hs {
        let junk = generate_junk(cfg);
        send_connected(sock, &junk).await;
        if !cfg.junk_interval.is_zero() {
            tokio::time::sleep(cfg.junk_interval).await;
        }
    }
}

pub async fn send_keepalive_junk(sock: &UdpSocket, cfg: &AetherNoizeConfig) {
    if !cfg.is_enabled() {
        return;
    }

    let base = cfg.jc_before_hs.max(1);
    let extra = rand::rng().random_range(0..=base);
    let count = base + extra;

    for _ in 0..count {
        let mut junk = generate_junk(cfg);
        if let Some(first) = junk.first_mut() {
            if *first >= 1 && *first <= 4 {
                *first = first.wrapping_add(0x40);
            }
        }
        send_connected(sock, &junk).await;

        let jitter = rand::rng().random_range(0..=8);
        let gap = cfg.junk_interval + Duration::from_millis(jitter);
        if !gap.is_zero() {
            tokio::time::sleep(gap).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_advertised_profile_resolves_to_its_own_shape() {
        assert!(!from_profile("off").is_enabled());
        assert_eq!(from_profile("light").jc, AetherNoizeConfig::light().jc);
        assert_eq!(from_profile("firewall").jc, AetherNoizeConfig::firewall().jc);
        assert_eq!(from_profile("gfw").jc, AetherNoizeConfig::gfw().jc);
        assert_eq!(from_profile("aggressive").jc, AetherNoizeConfig::aggressive().jc);
        assert_eq!(from_profile("quickcdnjscloudflarecom").jc, AetherNoizeConfig::quickcdnjscloudflarecom().jc);
    }

    #[test]
    fn firewall_and_gfw_are_not_silently_balanced() {
        let balanced = AetherNoizeConfig::balanced();
        assert_ne!(from_profile("firewall").jc, balanced.jc);
        assert_ne!(from_profile("gfw").jc, balanced.jc);
    }

    #[test]
    fn a_profile_name_is_matched_regardless_of_case_or_padding() {
        assert_eq!(from_profile("  GFW  ").jc, AetherNoizeConfig::gfw().jc);
    }

    #[test]
    fn the_counter_tag_advances_instead_of_repeating_the_clock() {
        let first = parse_cps("<c>");
        let second = parse_cps("<c>");
        assert_eq!(first.len(), 4);
        assert_ne!(first, second);
    }

    #[test]
    fn the_counter_tag_is_not_the_timestamp_tag() {
        let counter = parse_cps("<c>");
        let stamp = parse_cps("<t>");
        assert_ne!(counter, stamp);
    }
}
