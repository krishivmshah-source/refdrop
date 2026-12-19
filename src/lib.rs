pub mod crypto;
pub mod erasure;
pub mod wire;

#[cfg(test)]
mod tests {
    use crate::crypto::{derive_rendezvous_locator, open_envelope, seal_envelope, sha256};
    use crate::erasure::{decode_peeling, encode_striped_shards};
    use crate::wire::{decode_rfc1035_dns_txt_packet, encode_git_orphan_blob, encode_rfc1035_dns_txt_packet, hex_encode};

    #[test]
    fn test_sha256_nist_fips180_vector() {
        let digest = hex_encode(&sha256(b"abc"));
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_chacha20_hmac_envelope_and_tamper_rejection() {
        let psk = b"32-byte-pre-shared-mesh-secret!!";
        let nonce = [7u8; 12];
        let msg = b"wg0://endpoint=198.51.100.42:51820;pubkey=Qm9yZ2Vz";

        let mut sealed = seal_envelope(psk, 4096, nonce, msg);
        assert_eq!(open_envelope(psk, 4096, &sealed).unwrap(), msg);

        // Wrong epoch slot fails HKDF/HMAC verification
        assert!(open_envelope(psk, 4097, &sealed).is_err());

        // Single bit flip in ciphertext fails constant-time HMAC
        sealed[18] ^= 0x80;
        assert!(open_envelope(psk, 4096, &sealed).is_err());
    }

    #[test]
    fn test_rfc1035_dns_wire_and_erasure_packet_loss_recovery() {
        let psk = b"mesh-rendezvous-master-secret-01";
        let slot = 8_943_210u64;
        let (git_ref, dns_zone) = derive_rendezvous_locator(psk, slot);
        assert!(git_ref.starts_with("refs/drops/"));

        let secret_cfg = b"{\"quic_peer\":\"[2001:db8::9]:4433\",\"cert_pin\":\"sha256/9f8e7d6c5b4a\"}";
        let sealed = seal_envelope(psk, slot, [3u8; 12], secret_cfg);
        let (oid, blob) = encode_git_orphan_blob(&sealed);
        assert_eq!(oid.len(), 64);
        assert!(blob.starts_with(b"blob "));

        let shards = encode_striped_shards(&sealed, 24);
        let packets: Vec<Vec<u8>> = shards
            .iter()
            .map(|s| {
                let qname = format!("s{}.{}", s.shard_id, dns_zone);
                encode_rfc1035_dns_txt_packet(0x1337, &qname, s)
            })
            .collect();

        // Simulate severe UDP packet loss: drop shards 0, 2, and 4 (3 data shards completely missing!)
        let mut surviving = Vec::new();
        for (idx, pkt) in packets.iter().enumerate() {
            if idx == 0 || idx == 2 || idx == 4 {
                continue;
            }
            let (_, parsed_shard) = decode_rfc1035_dns_txt_packet(pkt).unwrap();
            surviving.push(parsed_shard);
        }

        let recovered_envelope = decode_peeling(&surviving).unwrap();
        let plaintext = open_envelope(psk, slot, &recovered_envelope).unwrap();
        assert_eq!(plaintext, secret_cfg);
    }
}
