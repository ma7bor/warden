//! Signed rules of engagement: the client and the tester each sign the
//! exact canonical contract text with Ed25519, and the proxy refuses to
//! serve a contract unless every required signer has signed it. Any change
//! to the text, even one that narrows the scope, needs fresh signatures.
//!
//! ```text
//! warden-key 1 <role> <secret key, 64 hex>      (private, keep off the agent's machine)
//! warden-pub 1 <role> <public key, 64 hex>      (one line per required signer)
//! warden-sig 1 <role> <public key> <signature, 128 hex>   (in <contract>.sig)
//! ```

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::ledger::hex;

/// Domain separation: a contract signature can't be replayed as anything else.
const CONTEXT: &[u8] = b"warden-contract-signature 1\n";

fn message(contract_text: &str) -> Vec<u8> {
    [CONTEXT, contract_text.as_bytes()].concat()
}

fn valid_role(role: &str) -> bool {
    (1..=32).contains(&role.len())
        && role
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// `"<tag> 1 <role> <hex>..."` → role and the remaining fields.
fn fields<'a>(line: &'a str, tag: &str, n: usize) -> Result<(&'a str, Vec<&'a str>), String> {
    let f: Vec<&str> = line.split(' ').collect();
    if f.len() != 3 + n || f[0] != tag || f[1] != "1" || !valid_role(f[2]) {
        return Err(format!("expected `{tag} 1 <role> ...`, got `{line}`"));
    }
    Ok((f[2], f[3..].to_vec()))
}

/// A new key pair as (secret line, public line).
pub fn keygen(role: &str) -> Result<(String, String), String> {
    if !valid_role(role) {
        return Err("role: 1-32 of a-z, 0-9, '-'".into());
    }
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| format!("no system randomness: {e}"))?;
    let key = SigningKey::from_bytes(&seed);
    Ok((
        format!("warden-key 1 {role} {}", hex(&seed)),
        format!(
            "warden-pub 1 {role} {}",
            hex(key.verifying_key().as_bytes())
        ),
    ))
}

/// Sign `contract_text` with a secret key line; returns the signature line.
pub fn sign(contract_text: &str, key_line: &str) -> Result<String, String> {
    let (role, f) = fields(key_line.trim_end(), "warden-key", 1)?;
    let seed = unhex::<32>(f[0]).ok_or("bad secret key")?;
    let key = SigningKey::from_bytes(&seed);
    let sig = key.sign(&message(contract_text));
    Ok(format!(
        "warden-sig 1 {role} {} {}",
        hex(key.verifying_key().as_bytes()),
        hex(&sig.to_bytes())
    ))
}

/// Check that every signer in `signers_text` has a valid signature on
/// `contract_text` in `sigs_text`. Returns the roles that signed.
pub fn check(
    contract_text: &str,
    sigs_text: &str,
    signers_text: &str,
) -> Result<Vec<String>, String> {
    let mut signers = Vec::new();
    for line in signers_text.lines().filter(|l| !l.is_empty()) {
        let (role, f) = fields(line, "warden-pub", 1)?;
        let key = unhex::<32>(f[0])
            .and_then(|b| VerifyingKey::from_bytes(&b).ok())
            .ok_or(format!("bad public key for {role}"))?;
        signers.push((role, key));
    }
    if signers.is_empty() {
        return Err("no signers listed".into());
    }
    let mut sigs = Vec::new();
    for line in sigs_text.lines().filter(|l| !l.is_empty()) {
        let (_, f) = fields(line, "warden-sig", 2)?;
        let key = unhex::<32>(f[0]).ok_or("bad public key in signature")?;
        let sig = unhex::<64>(f[1]).ok_or("bad signature encoding")?;
        sigs.push((key, Signature::from_bytes(&sig)));
    }
    let msg = message(contract_text);
    let mut roles = Vec::new();
    for (role, key) in signers {
        let signed = sigs
            .iter()
            .any(|(k, s)| k == key.as_bytes() && key.verify_strict(&msg, s).is_ok());
        if !signed {
            return Err(format!("missing or invalid signature from {role}"));
        }
        roles.push(role.to_string());
    }
    Ok(roles)
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: &str = "warden-contract 1\nid t\n";

    #[test]
    fn both_parties_must_sign_the_exact_text() {
        let (ck, cp) = keygen("client").unwrap();
        let (tk, tp) = keygen("tester").unwrap();
        let signers = format!("{cp}\n{tp}\n");
        let cs = sign(C, &ck).unwrap();
        let ts = sign(C, &tk).unwrap();

        assert_eq!(
            check(C, &format!("{cs}\n{ts}\n"), &signers).unwrap(),
            ["client", "tester"]
        );
        // One signature is not enough.
        assert!(check(C, &format!("{cs}\n"), &signers).is_err());
        // A changed contract invalidates both.
        let changed = C.replace("id t", "id u");
        assert!(check(&changed, &format!("{cs}\n{ts}\n"), &signers).is_err());
        // A signature from someone not listed doesn't count.
        let (ok, _) = keygen("client").unwrap();
        let other = sign(C, &ok).unwrap();
        assert!(check(C, &format!("{other}\n{ts}\n"), &signers).is_err());
        // A flipped signature bit is rejected.
        let mut bad = cs.clone().into_bytes();
        let last = bad.len() - 1;
        bad[last] = if bad[last] == b'0' { b'1' } else { b'0' };
        let bad = String::from_utf8(bad).unwrap();
        assert!(check(C, &format!("{bad}\n{ts}\n"), &signers).is_err());
        assert!(check(C, "", "").is_err());
    }

    #[test]
    fn malformed_lines_are_errors() {
        assert!(keygen("Client").is_err());
        assert!(sign(C, "warden-key 1 client zz").is_err());
        assert!(check(C, "warden-sig 1 client 00 00\n", "warden-pub 1 client 00\n").is_err());
    }
}
