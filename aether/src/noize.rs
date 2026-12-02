use std::net::SocketAddr;
use std::time::Duration;

use rand::Rng;
use rand::RngExt;
use tokio::net::UdpSocket;

#[derive(Debug, Clone)]
pub struct NoizeConfig {
    pub jc_before_hs: usize,
    pub jc_after_i1: usize,
    pub jmin: usize,
    pub jmax: usize,
    pub i1: Option<String>,
    pub i2: Option<String>,
    pub junk_interval: Duration,
}

impl NoizeConfig {
    pub fn off() -> Self {
        Self {
            jc_before_hs: 0,
            jc_after_i1: 0,
            jmin: 0,
            jmax: 0,
            i1: None,
            i2: None,
            junk_interval: Duration::ZERO,
        }
    }

    pub fn firewall() -> Self {
        Self {
            jc_before_hs: 2,
            jc_after_i1: 2,
            jmin: 48,
            jmax: 190,
            i1: Some("<b 0d0a0d0a><t><r 24>".to_string()),
            i2: Some("<r 48>".to_string()),
            junk_interval: Duration::from_millis(4),
        }
    }

    pub fn light() -> Self {
        Self {
            jc_before_hs: 1,
            jc_after_i1: 0,
            jmin: 32,
            jmax: 96,
            i1: Some("<b 0d0a0d0a><t><r 16>".to_string()),
            i2: None,
            junk_interval: Duration::from_millis(3),
        }
    }

    pub fn quickcdnjscloudflarecom() -> Self {
        Self {
            jc_before_hs: 1,
            jc_after_i1: 1,
            jmin: 40,
            jmax: 70,
            i1: Some("<b 0xc000000001082760f7e85241628603c222a3404f6423e8f59d4d87216816952c86b076a50a9c08731a2b5de917e37e5f8d1653631c0b8230ce5346f614dd13e94408a448ccc5579cf063915b2fb7d12d00488d11d95a1e6d364c45a7fdb8d2159277c7447f82276b69a0640a7106dc3e229d0f8508120e352a4d6ad043f36cbca23fddbf37c7ee4e9b5b36c5b68bfd8907ec215324d5f690d92d5f48987ce9e685125a1032091de7be3f703a0038031e524bad8b3518fbe8846cc80296e7f862ba7fdfbf5d4bd42d09155831a733a7f206348b178fa7c7d64d031a32d0ceddc4d00e274811062dee1bbf419d67af287384da22bf5c6213f2a69b6247b6a21807de9b1a81cb5583b0a18c2be5e49fd9be6ec9eec58dba2ba5afd5dd8dc89bc8fd323258df11699b82287ceb84e9f8ae418895793c8055d491e980ce9f09bb1c33d6591d61260c8ebc41f72a412d98fecbc5d82d11eaab0846111103c34cce7295f935dd1fdbe002a83eb3b0f2c35cc390ca51435aaaf3e52ef2eddb39c07070d89c8d21f10f42555889f53917655fb63ad33032622c78390b79516d02894809cccdf8db8e6fa66843ec04c7f7b1de06296951f8aab81a65ec6c6e7aecabd1e5564cb3cbc60f1a51eaf0b90da098edc1394bd1c87a09776def9793a1aaa4c541d446006f54487ff2423fcef43cc12d366682040617ba7e6b82cfb367b610a1f39d14d5c327ef4ce653a7c910c7bd7621b60c5e2de7530567203363e0ecdf08f37b4a45ce58df810b7e56f1206a3589069d6cdd8a2775e694ac601bce4e4e3fb573cd5ab9bbe72c65caec3325218b3ddf25e1701a1d8834d446903ee568a68ef5b48f83a67ba054da7672e075b6b50a416563a138bdc59f6d3510e4e0dea4020534ecd6c33a313210ba51570fbf2742b687d763397af72031028b160660bcd9c2ac8c3b7ae9cdd1f409ca200505f90b91b2927363a0895eed7f082f610af333f388bb9c117bcc4ea7acd63988eafdbbcc27be723bfa0b86bba9a11109947f580b17b47288368270cc4caed1a519a94ce0c85636f540b76076b30fbeab0e5722e79770b0db8f72fcbdbbc3a4b8a56b9155628e4607d66110d8a8d6b9e651cda153b0d0342d63770319f45ba91869e247df9a3e6ab8278445c81748f60ed2771c1e74ef042324b9af5b2492a9962b5edc2d5912b9fa50cef96ef3669d76f64c69489d046a9a111e1d2605de652c063efed6c38590a251c0f8be3abcba0b4f9281f6190d24de0df17746d36ba1f6304a88934a3b178ea3779fa3106cf24f413ab0e17a26d5af6cfb7dc55e3e0067f078a54cf3ccb4bd216515f4145beb10ae994b9e9f6f208ac8d216d22837c19d28249fe0100593e7177e0c1d0afdbcbc67ea88336b431c03ba48cfd6415e42503fdd722a389a9c4fac0948b892659633987af3d9515095563a34d81830b7229c56ffea2948dea3e6b73f7ba3b57bf45039fd47ae0fcd89cfa90bd4ef8ca3cfe61a084b36366d37ccfe0293a1ae5d289bfd4ed6108eb1ac4cf69b502d45a2b0141c9bb15f26e25b1318530d0b6dd2262b5fe913c0be59782161239b5b53727a0f30af977a730024951e8d32761e665ba64468ff0abf39166b6381ddaf0eb7170b916b61c669de324c10243346dd0b0f99ad92a323aa4864ac2ef8b11702fb70fd7d30daefb594f2f9328f9cb6ecc84465f3d437150036ce92d961d9a28ba8d84f5ec13e4945c229106db1a44c607113e9f975bf3f8938bc12d3>".to_string()),
            i2: Some("<b 0xc000000001082760f7e85241628603c222a3404f6423e8f59d4d87216816952c86b076a50a9c08731a2b5de917e37e5f8d1653631c0b8230ce5346f614dd13e94408a448ccc5579cf063915b2fb7d12d00488d11d95a1e6d364c45a7fdb8d2159277c7447f82276b69a0640a7106dc3e229d0f8508120e352a4d6ad043f36cbca23fddbf37c7ee4e9b5b36c5b68bfd8907ec215324d5f690d92d5f48987ce9e685125a1032091de7be3f703a0038031e524bad8b3518fbe8846cc80296e7f862ba7fdfbf5d4bd42d09155831a733a7f206348b178fa7c7d64d031a32d0ceddc4d00e274811062dee1bbf419d67af287384da22bf5c6213f2a69b6247b6a21807de9b1a81cb5583b0a18c2be5e49fd9be6ec9eec58dba2ba5afd5dd8dc89bc8fd323258df11699b82287ceb84e9f8ae418895793c8055d491e980ce9f09bb1c33d6591d61260c8ebc41f72a412d98fecbc5d82d11eaab0846111103c34cce7295f935dd1fdbe002a83eb3b0f2c35cc390ca51435aaaf3e52ef2eddb39c07070d89c8d21f10f42555889f53917655fb63ad33032622c78390b79516d02894809cccdf8db8e6fa66843ec04c7f7b1de06296951f8aab81a65ec6c6e7aecabd1e5564cb3cbc60f1a51eaf0b90da098edc1394bd1c87a09776def9793a1aaa4c541d446006f54487ff2423fcef43cc12d366682040617ba7e6b82cfb367b610a1f39d14d5c327ef4ce653a7c910c7bd7621b60c5e2de7530567203363e0ecdf08f37b4a45ce58df810b7e56f1206a3589069d6cdd8a2775e694ac601bce4e4e3fb573cd5ab9bbe72c65caec3325218b3ddf25e1701a1d8834d446903ee568a68ef5b48f83a67ba054da7672e075b6b50a416563a138bdc59f6d3510e4e0dea4020534ecd6c33a313210ba51570fbf2742b687d763397af72031028b160660bcd9c2ac8c3b7ae9cdd1f409ca200505f90b91b2927363a0895eed7f082f610af333f388bb9c117bcc4ea7acd63988eafdbbcc27be723bfa0b86bba9a11109947f580b17b47288368270cc4caed1a519a94ce0c85636f540b76076b30fbeab0e5722e79770b0db8f72fcbdbbc3a4b8a56b9155628e4607d66110d8a8d6b9e651cda153b0d0342d63770319f45ba91869e247df9a3e6ab8278445c81748f60ed2771c1e74ef042324b9af5b2492a9962b5edc2d5912b9fa50cef96ef3669d76f64c69489d046a9a111e1d2605de652c063efed6c38590a251c0f8be3abcba0b4f9281f6190d24de0df17746d36ba1f6304a88934a3b178ea3779fa3106cf24f413ab0e17a26d5af6cfb7dc55e3e0067f078a54cf3ccb4bd216515f4145beb10ae994b9e9f6f208ac8d216d22837c19d28249fe0100593e7177e0c1d0afdbcbc67ea88336b431c03ba48cfd6415e42503fdd722a389a9c4fac0948b892659633987af3d9515095563a34d81830b7229c56ffea2948dea3e6b73f7ba3b57bf45039fd47ae0fcd89cfa90bd4ef8ca3cfe61a084b36366d37ccfe0293a1ae5d289bfd4ed6108eb1ac4cf69b502d45a2b0141c9bb15f26e25b1318530d0b6dd2262b5fe913c0be59782161239b5b53727a0f30af977a730024951e8d32761e665ba64468ff0abf39166b6381ddaf0eb7170b916b61c669de324c10243346dd0b0f99ad92a323aa4864ac2ef8b11702fb70fd7d30daefb594f2f9328f9cb6ecc84465f3d437150036ce92d961d9a28ba8d84f5ec13e4945c229106db1a44c607113e9f975bf3f8938bc12d3>".to_string()),
            junk_interval: Duration::from_millis(3),
        }
    }

    pub fn gfw() -> Self {
        Self {
            jc_before_hs: 2,
            jc_after_i1: 1,
            jmin: 64,
            jmax: 256,
            i1: Some("<b 0d0a0d0a><t><r 24>".to_string()),
            i2: Some("<r 32>".to_string()),
            junk_interval: Duration::from_millis(5),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.jc_before_hs > 0 || self.jc_after_i1 > 0 || self.i1.is_some()
    }
}

pub fn from_profile(name: &str) -> NoizeConfig {
    match name {
        "off" | "none" => NoizeConfig::off(),
        "light" => NoizeConfig::light(),
        "gfw" | "aggressive" | "heavy" => NoizeConfig::gfw(),
        "quickcdnjscloudflarecom" => NoizeConfig::quickcdnjscloudflarecom(),
        _ => NoizeConfig::firewall(),
    }
}

fn junk_packet(cfg: &NoizeConfig) -> Vec<u8> {
    let mut rng = rand::rng();
    let (lo, hi) = if cfg.jmax > cfg.jmin && cfg.jmin > 0 {
        (cfg.jmin, cfg.jmax)
    } else {
        (40, 90)
    };
    let size = rng.random_range(lo..=hi);
    let mut buf = vec![0u8; size];
    rand::rng().fill_bytes(&mut buf);
    buf
}

fn parse_cps(spec: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let bytes = spec.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let end = match spec[i..].find('>') {
            Some(e) => i + e,
            None => break,
        };
        let inner = spec[i + 1..end].trim();
        let mut parts = inner.splitn(2, char::is_whitespace);
        let tag = parts.next().unwrap_or("");
        let data = parts.next().unwrap_or("").trim();

        match tag {
            "b" => {
                let hexstr: String = data.chars().filter(|c| !c.is_whitespace()).collect();
                if let Ok(decoded) = hex::decode(&hexstr) {
                    out.extend_from_slice(&decoded);
                }
            }
            "t" => {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0);
                out.extend_from_slice(&ts.to_be_bytes());
            }
            "n" => {
                let nonce: u64 = rand::random();
                out.extend_from_slice(&nonce.to_be_bytes());
            }
            "r" => {
                let len: usize = data.parse().unwrap_or(0).min(1024);
                if len > 0 {
                    let mut r = vec![0u8; len];
                    rand::rng().fill_bytes(&mut r);
                    out.extend_from_slice(&r);
                }
            }
            _ => {}
        }

        i = end + 1;
    }
    out
}

async fn send_junk(sock: &UdpSocket, peer: SocketAddr, pkt: &[u8]) -> std::io::Result<usize> {
    if sock.peer_addr().is_ok() {
        return sock.send(pkt).await;
    }
    let target = match sock.local_addr() {
        Ok(local) => crate::upstream::relay_target(local, peer),
        Err(_) => peer,
    };
    sock.send_to(pkt, target).await
}

pub async fn pre_handshake(sock: &UdpSocket, peer: SocketAddr, cfg: &NoizeConfig) {
    if !cfg.is_enabled() {
        return;
    }

    log::trace!("sending {} junk packets before handshake", cfg.jc_before_hs);

    for i in 0..cfg.jc_before_hs {
        let pkt = junk_packet(cfg);
        match send_junk(sock, peer, &pkt).await {
            Ok(n) => log::trace!("junk[{i}] sent {n} bytes"),
            Err(e) => log::debug!("junk[{i}] send failed: {e}"),
        }
        if !cfg.junk_interval.is_zero() {
            tokio::time::sleep(cfg.junk_interval).await;
        }
    }

    if let Some(i1) = &cfg.i1 {
        let pkt = parse_cps(i1);
        if !pkt.is_empty() {
            match send_junk(sock, peer, &pkt).await {
                Ok(n) => log::trace!("signature i1 sent {n} bytes"),
                Err(e) => log::debug!("signature i1 send failed: {e}"),
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    for i in 0..cfg.jc_after_i1 {
        let pkt = junk_packet(cfg);
        match send_junk(sock, peer, &pkt).await {
            Ok(n) => log::trace!("junk_after[{i}] sent {n} bytes"),
            Err(e) => log::debug!("junk_after[{i}] send failed: {e}"),
        }
        if !cfg.junk_interval.is_zero() {
            tokio::time::sleep(cfg.junk_interval).await;
        }
    }

    if let Some(i2) = &cfg.i2 {
        let pkt = parse_cps(i2);
        if !pkt.is_empty() {
            match send_junk(sock, peer, &pkt).await {
                Ok(n) => log::trace!("signature i2 sent {n} bytes"),
                Err(e) => log::debug!("signature i2 send failed: {e}"),
            }
        }
    }

    log::trace!("obfuscation pre-handshake complete");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_profile_the_app_offers_maps_to_a_distinct_config() {
        let off = from_profile("off");
        let light = from_profile("light");
        let balanced = from_profile("balanced");
        let aggressive = from_profile("aggressive");
        let quickcdnjscloudflarecom = from_profile("quickcdnjscloudflarecom");

        assert!(!off.is_enabled());
        assert!(light.is_enabled());
        assert!(balanced.is_enabled());
        assert!(aggressive.is_enabled());
        assert!(quickcdnjscloudflarecom.is_enabled());

        assert_ne!(light.jmax, balanced.jmax);
        assert_ne!(balanced.jmax, aggressive.jmax);
    }

    #[test]
    fn noise_grows_with_the_profile_level() {
        let light = from_profile("light");
        let balanced = from_profile("balanced");
        let aggressive = from_profile("aggressive");

        assert!(light.jmax < balanced.jmax);
        assert!(balanced.jmax < aggressive.jmax);
    }

    #[test]
    fn the_legacy_profile_names_still_work() {
        assert_eq!(from_profile("firewall").jmax, from_profile("balanced").jmax);
        assert_eq!(from_profile("gfw").jmax, from_profile("aggressive").jmax);
        assert!(!from_profile("none").is_enabled());
    }

    #[test]
    fn an_unknown_profile_falls_back_to_the_balanced_default() {
        assert_eq!(
            from_profile("something-else").jmax,
            from_profile("balanced").jmax
        );
    }
}
