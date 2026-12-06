//! DNS engine: wire handling, Fake-IP store, UDP and TCP front.

mod cache;
pub mod encrypted;
pub mod fakeip;
pub mod server;
pub mod wire;

pub use fakeip::{FakeIp, FakeLease};
pub use server::{DnsConfig, SharedFakeIp, Suffixes, Upstream, serve, serve_udp, serve_udp_marked};

#[cfg(feature = "fuzzing")]
pub fn fuzz_wire(packet: &[u8]) {
    let mut query = packet.to_vec();
    if let Some(flags) = query.get_mut(2) {
        *flags &= 0x7f;
    }
    if let Some(q) = wire::parse_query(&query) {
        std::hint::black_box(wire::query_edns(packet, &q));
        std::hint::black_box(wire::complete_response(packet, &q, true));
        std::hint::black_box(wire::cache_ttls(packet, &q));
    }
}
