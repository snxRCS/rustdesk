mod custom_server;
use hbb_common::{ResultType, base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _}};
use custom_server::*;

// SECURITY GAP (documented, not fixed here): this dev tool only base64-encodes the raw
// `CustomServer` JSON -- it never calls `sign::sign()`, so the names it prints are exactly the
// kind of unsigned payload that `custom_server::get_custom_server_from_config_string` now
// rejects (it requires `sign::verify` to succeed unconditionally; see the fix there).
//
// To make `gen_name` produce a filename the client will actually accept, it would need the
// Ed25519 *secret* key matching the public key constant `PK` hard-coded inside
// `get_custom_server_from_config_string` (in `custom_server.rs`). That secret key is not present
// anywhere in this repository (searched for the matching key material and for any
// `sign::SecretKey`/`gen_keypair` usage tied to it -- found none): `PK` is presumably
// rustdesk.com's own production public key, whose private half this fork was never given. There
// is no legitimate local keypair to sign with, so inventing one here would be fake key material
// masquerading as a real fix, which is explicitly out of scope.
//
// Net effect: `gen_name` remains a decorative/legacy tool that cannot produce a filename the
// now-corrected client will trust. If this MSP needs real signed custom-server filenames, it
// needs its own Ed25519 keypair, with the public half swapped into `custom_server.rs`'s `PK` and
// the secret half used here via `sign::sign()`.
fn gen_name(lic: &CustomServer) -> ResultType<String> {
    let tmp = URL_SAFE_NO_PAD.encode(&serde_json::to_vec(lic)?);
    Ok(tmp.chars().rev().collect())
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let api = args.get(2).cloned().unwrap_or_default();
    let relay = args.get(3).cloned().unwrap_or_default();
    if args.len() >= 2 {
        match gen_name(&CustomServer {
            key: args[0].clone(),
            host: args[1].clone(),
            api,
            relay,
        }) {
            Ok(name) => println!("rustdesk-custom_serverd-{}.exe", name),
            Err(e) => println!("{:?}", e),
        }
    }
    if args.len() == 1 {
        println!("{:?}", get_custom_server_from_string(&args[0]));
    }
}
