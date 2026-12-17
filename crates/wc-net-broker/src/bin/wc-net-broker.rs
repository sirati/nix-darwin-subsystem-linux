#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
fn main() -> std::io::Result<()> {
    wc_net_broker::coordinator::run()
}
