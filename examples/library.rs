//! The client as a library: orders and cancels without a pipe, each one before its
//! signer is checked, and the signer a moment later.
//!
//!   cargo run --release --example library -- HOST:PORT KEY_FILE

use std::collections::HashSet;

use firstlight::{msgpack_to_json, stream, Event, Verify};

fn main() -> Result<(), firstlight::Failed> {
    let mut a = std::env::args().skip(1);
    let (Some(server), Some(key)) = (a.next(), a.next()) else {
        eprintln!("usage: library HOST:PORT KEY_FILE");
        std::process::exit(2)
    };
    let options = ["--server", &server, "--key-file", &key, "--per-action", "--kinds", "order,cancel", "--verify", "after"];
    // what was handed over and is not checked yet: (bundle, place in it)
    let mut waiting = HashSet::new();
    stream(&options, |event| {
        match event {
            Event::Action { act, verify, .. } => {
                if verify == Verify::Pending {
                    waiting.insert((act.hash, act.index));
                }
                // nobody has checked yet who sent this
                let action = msgpack_to_json(act.action).unwrap_or_default();
                println!("{} {verify:?} {action}", act.kind_name());
            }
            Event::Check { act, verify, .. } => {
                waiting.remove(&(act.hash, act.index));
                match verify {
                    // the address the signature gives. An action that was changed on its way gives
                    // another one: compare it with the senders you act on
                    Verify::Ok(signer) => {
                        let signer: String = signer.iter().map(|b| format!("{b:02x}")).collect();
                        println!("action {} of bundle {} was signed by 0x{signer}", act.index, act.seq)
                    }
                    _ => println!("action {} of bundle {} has no good signature: do not use it", act.index, act.seq),
                }
            }
            // a gap or a restart: a connection that broke can leave actions without their check
            Event::Control(json) => println!("{}, {} not checked", String::from_utf8_lossy(json), waiting.len()),
            _ => {}
        }
        true // go on; false ends the call
    })
}
