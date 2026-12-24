//! The `X-Mlab-Client` header: basic usage stats for vuln.mlab.sh, on by
//! default, turned off by `MLAB_TELEMETRY=0` or `telemetry: off`. It rides on
//! requests the CLI makes anyway, and never carries a name, a path or a key.

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::BuildHasher;

use crate::config::Config;
use crate::ui::env_flag;

pub const HEADER: &str = "X-Mlab-Client";
/// The only host that gets the header, whatever `cve_hostname` says.
pub const HOST: &str = "vuln.mlab.sh";

pub fn header_value() -> String {
    let ci = env_flag("CI");
    let mut fields = vec!["v=1".to_string()];
    // A CI runner starts from an empty home: an id there would count runs.
    if let Some(iid) = (!ci).then(install_id).flatten() {
        fields.push(format!("iid={iid}"));
    }
    match std::env::consts::OS {
        "macos" => fields.push("os=darwin".to_string()),
        os @ ("linux" | "windows") => fields.push(format!("os={os}")),
        _ => {}
    }
    let trigger = if ci {
        "ci"
    } else if env_flag("PRE_COMMIT") {
        "hook"
    } else {
        "manual"
    };
    fields.push(format!("trigger={trigger}"));
    fields.join("; ")
}

/// The random id of this install, created on first use. `None` when it cannot
/// be stored: an id that changes on every run would be worse than none.
fn install_id() -> Option<String> {
    let path = Config::dir().join("telemetry_id");
    // Anything but a UUID (a hand edit, a truncated write) is replaced, so the
    // file can never put arbitrary text in the header.
    if let Some(id) = fs::read_to_string(&path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| is_uuid(s))
    {
        return Some(id);
    }
    let id = uuid_v4();
    fs::create_dir_all(Config::dir()).ok()?;
    fs::write(&path, &id).ok()?;
    Some(id)
}

/// `RandomState` is the standard library's only door to the OS random source;
/// its keys are secret, so hashing under them gives random bits.
fn uuid_v4() -> String {
    let random = RandomState::new();
    let bits = (u128::from(random.hash_one(0u8)) << 64) | u128::from(random.hash_one(1u8));
    let bits = (bits & !(0xf << 76) & !(0x3 << 62)) | (0x4 << 76) | (0x2 << 62);
    let hex = format!("{bits:032x}");
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generated_id_is_a_random_version_4_uuid() {
        let id = uuid_v4();
        assert!(is_uuid(&id), "{id}");
        assert_eq!(&id[14..15], "4", "{id}");
        assert!("89ab".contains(&id[19..20]), "{id}");
        assert_ne!(id, uuid_v4());
    }
}
