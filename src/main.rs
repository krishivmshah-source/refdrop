use std::time::Instant;
use refdrop::crypto::{derive_rendezvous_locator, open_envelope, seal_envelope};
use refdrop::erasure::{decode_peeling, encode_striped_shards};
use refdrop::wire::{
    decode_rfc1035_dns_txt_packet, encode_git_orphan_blob, encode_rfc1035_dns_txt_packet,
};

fn main() {
    let cmd = std::env::args().nth(1).unwrap_or_else(|| "all".to_string());
    match cmd.as_str() {
        "simulate-loss" => run_monte_carlo_loss_simulation(),
        _ => {
            run_dead_drop_demo();
            println!();
            run_monte_carlo_loss_simulation();
        }
    }
}

fn run_dead_drop_demo() {
    println!("=== RefDrop: Zero-Server Encrypted Dead-Drop over Git Refs & DNS TXT ===");
    let psk = b"shared-edge-cluster-bootstrap-k!";
    let epoch_slot = 5_691_420u64;
    let payload = br#"{"cluster":"uk-lon-edge","wg_endpoint":"203.0.113.77:51820","bootstrap_key":"ed25519:8f91a2"}"#;

    let (git_ref, dns_zone) = derive_rendezvous_locator(psk, epoch_slot);
    let sealed = seal_envelope(psk, epoch_slot, [0x42; 12], payload);
    let (blob_oid, git_blob) = encode_git_orphan_blob(&sealed);
    let shards = encode_striped_shards(&sealed, 24);

    let dns_packets: Vec<Vec<u8>> = shards
        .iter()
        .map(|s| encode_rfc1035_dns_txt_packet(0xCAFE, &format!("s{}.{}", s.shard_id, dns_zone), s))
        .collect();

    println!("Rotating Git Ref  : {} -> blob {} ({} B)", git_ref, &blob_oid[..16], git_blob.len());
    println!(
        "DNS TXT Shards    : {} RFC 1035 UDP packets under *.{} (avg {} B/pkt)",
        dns_packets.len(),
        dns_zone,
        dns_packets.iter().map(|p| p.len()).sum::<usize>() / dns_packets.len()
    );

    // Drop 3 systematic data shards and recover from parity stripes
    let surviving: Vec<_> = dns_packets
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != 0 && i != 2 && i != 4)
        .map(|(_, pkt)| decode_rfc1035_dns_txt_packet(pkt).unwrap().1)
        .collect();

    let recovered = decode_peeling(&surviving).unwrap();
    let opened = open_envelope(psk, epoch_slot, &recovered).unwrap();
    println!("Recovered Payload : {}", std::str::from_utf8(&opened).unwrap());
}

fn run_monte_carlo_loss_simulation() {
    println!("=== Monte Carlo UDP DNS Packet-Loss Peeling Recovery Benchmark (2,000 trials/rate) ===");
    let psk = b"monte-carlo-benchmark-secret-key";
    let sealed = seal_envelope(psk, 100, [9u8; 12], &[0xAB; 144]);
    let shards = encode_striped_shards(&sealed, 24);
    let n_total = shards.len();
    let trials = 2_000usize;

    let mut rng = 0x9E37_79B9_7F4A_7C15u64;
    let mut next_u32 = || -> u32 {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        (rng >> 32) as u32
    };

    let t0 = Instant::now();
    for &drop_pct in &[10u32, 20, 30, 35] {
        let mut ok = 0usize;
        for _ in 0..trials {
            let surviving: Vec<_> = shards
                .iter()
                .filter(|_| (next_u32() % 100) >= drop_pct)
                .cloned()
                .collect();
            if let Ok(rec) = decode_peeling(&surviving) {
                if rec == sealed {
                    ok += 1;
                }
            }
        }
        println!(
            "UDP Packet Drop {:>2}% ({} total shards) -> Peeling Recovery Rate: {:>6.2}%",
            drop_pct,
            n_total,
            (ok as f64 / trials as f64) * 100.0
        );
    }
    println!("Completed 8,000 erasure trials in {:.2} ms", t0.elapsed().as_secs_f64() * 1000.0);
}
