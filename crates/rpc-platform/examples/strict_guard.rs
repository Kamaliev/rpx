//! Controlled-Linux leak-test helper. Not a router strict-mode activation command.
use rpc_platform::strict::{KernelGuardPlan, PinnedEndpoint, Prefix, Selector};

fn main() {
    let mut arguments = std::env::args().skip(1);
    let source = arguments.next().expect("source IPv4 prefix");
    let source6 = arguments.next().expect("source IPv6 prefix");
    let endpoint = arguments.next().expect("numeric proxy endpoint");
    let mode = arguments.next();
    let plan = KernelGuardPlan {
        protected: vec![
            Selector::Source(Prefix::parse(&source).unwrap()),
            Selector::Source(Prefix::parse(&source6).unwrap()),
        ],
        local: vec![],
        strict_marks: vec![0x6000],
        endpoints: vec![PinnedEndpoint {
            mark: 0x6000,
            address: endpoint.parse().unwrap(),
            verification_required: mode.as_deref() == Some("--lease"),
        }],
        input_ports: Vec::new(),
        transparent_input: false,
    };
    if matches!(mode.as_deref(), Some("--install" | "--lease")) {
        plan.install_controlled_linux().unwrap();
        if mode.as_deref() == Some("--lease") {
            rpc_platform::strict::set_mark_verification(
                0x6000,
                Some(std::time::Duration::from_millis(500)),
            )
            .unwrap();
        }
    } else {
        print!("{}", plan.compile().unwrap());
    }
}
