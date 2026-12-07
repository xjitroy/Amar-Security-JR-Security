//! Strict parser for a single AOSP RUN_ANY_IN_BACKGROUND readback.
//! The result describes AppOps evidence, never an OEM battery-mode claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode { Allow, Ignore, Deny, Default, Foreground }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Evidence { pub package: Option<Mode>, pub uid: Option<Mode>, pub default: Option<Mode> }
fn mode(s: &str) -> Option<Mode> {
    match s.split(';').next()?.trim() {
        "allow" => Some(Mode::Allow), "ignore" => Some(Mode::Ignore),
        "deny" | "errored" => Some(Mode::Deny), "default" => Some(Mode::Default),
        "foreground" => Some(Mode::Foreground), _ => None
    }
}
impl Mode {
    pub fn name(self) -> &'static str {
        match self { Self::Allow=>"allow",Self::Ignore=>"ignore",Self::Deny=>"deny",Self::Default=>"default",Self::Foreground=>"foreground" }
    }
}
pub fn parse(output: &str) -> Option<Evidence> {
    if output.len() > 8192 { return None; }
    let mut e = Evidence::default();
    let mut no_ops = false;
    for line in output.lines().map(str::trim).filter(|x| !x.is_empty()) {
        if line == "No operations." {
            if no_ops { return None; }
            no_ops = true;
            continue;
        }
        let (slot, value) = if let Some(v) = line.strip_prefix("Uid mode: RUN_ANY_IN_BACKGROUND: ") {
            (&mut e.uid, v)
        } else if let Some(v) = line.strip_prefix("RUN_ANY_IN_BACKGROUND: ") {
            (&mut e.package, v)
        } else {
            (&mut e.default, line.strip_prefix("Default mode: ")?)
        };
        if slot.is_some() { return None; }
        *slot = Some(mode(value)?);
    }
    if no_ops && (e.package.is_some() || e.uid.is_some()) { return None; }
    if !no_ops && e.default.is_some() { return None; }
    if e == Evidence::default() { None } else { Some(e) }
}
pub fn describe(output: &str) -> Option<String> {
    let e = parse(output)?;
    let text = |m: Option<Mode>| m.map(Mode::name).unwrap_or("not reported");
    Some(format!("Package: {} · UID: {} · Default: {}", text(e.package), text(e.uid), text(e.default)))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn reads_explicit() { assert_eq!(parse("RUN_ANY_IN_BACKGROUND: ignore; time=+3s ago").unwrap().package,Some(Mode::Ignore)); }
    #[test] fn reads_uid_separately() { let e=parse("Uid mode: RUN_ANY_IN_BACKGROUND: ignore\nRUN_ANY_IN_BACKGROUND: allow").unwrap(); assert_eq!(e.uid,Some(Mode::Ignore)); assert_eq!(e.package,Some(Mode::Allow)); }
    #[test] fn default_is_not_explicit() { let e=parse("No operations.\nDefault mode: allow").unwrap(); assert_eq!(e.default,Some(Mode::Allow)); assert_eq!(e.package,None); }
    #[test] fn unknown_never_assumed() { for v in ["No operations.","","Error: denied","RUN_ANY_IN_BACKGROUND: mystery","RUN_ANY_IN_BACKGROUND: allow\nRUN_ANY_IN_BACKGROUND: ignore","No operations.\nRUN_ANY_IN_BACKGROUND: allow"] { assert_eq!(parse(v),None); } }
    #[test] fn bounded() { assert!(parse(&"a".repeat(8193)).is_none()); }
}

/// Only a single package-level allow/ignore mode, or the reported default
/// allow/ignore when no operation exists, is eligible for reversible changes.
/// UID overrides, foreground, denied and unknown modes are not writable here.
pub fn reversible_mode(raw:&str)->Option<&'static str> {
    let e=parse(raw)?;
    if e.uid.is_some() {return None;}
    match e.package.or(e.default) {
        Some(Mode::Allow)=>Some("allow"),
        Some(Mode::Ignore)=>Some("ignore"),
        _=>None,
    }
}
#[cfg(test)]
mod reversible_tests {
    use super::*;
    #[test] fn actual_modes() {
        assert_eq!(reversible_mode("RUN_ANY_IN_BACKGROUND: ignore"),Some("ignore"));
        assert_eq!(reversible_mode("No operations.\nDefault mode: allow"),Some("allow"));
    }
    #[test] fn refuses_overrides_and_unknowns() {
        for raw in ["Uid mode: RUN_ANY_IN_BACKGROUND: ignore\nRUN_ANY_IN_BACKGROUND: allow",
                    "RUN_ANY_IN_BACKGROUND: foreground","RUN_ANY_IN_BACKGROUND: default","No operations.",
                    "RUN_ANY_IN_BACKGROUND: deny"] {assert_eq!(reversible_mode(raw),None);}
    }
}

/// For system qualification, only a reported default-allow state or an
/// explicit ignore state is recognized. An explicit allow row is ambiguous:
/// AOSP can retain an operation row even when its mode equals the default.
pub fn system_trial_state(raw:&str)->Option<&'static str>{
    let e=parse(raw)?;
    if e.uid.is_some(){return None;}
    match(e.package,e.default){
        (None,Some(Mode::Allow))=>Some("default_allow"),
        (Some(Mode::Ignore),None)=>Some("ignore"),
        _=>None,
    }
}
#[cfg(test)]mod system_trial_tests{
    use super::*;
    #[test]fn known(){assert_eq!(system_trial_state("No operations.\nDefault mode: allow"),Some("default_allow"));assert_eq!(system_trial_state("RUN_ANY_IN_BACKGROUND: ignore"),Some("ignore"));}
    #[test]fn refuses_ambiguous(){for s in ["RUN_ANY_IN_BACKGROUND: allow","RUN_ANY_IN_BACKGROUND: default","Uid mode: RUN_ANY_IN_BACKGROUND: ignore","No operations.\nDefault mode: ignore"]{assert!(system_trial_state(s).is_none());}}
}
