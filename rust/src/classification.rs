//! Conservative classification. A package label is never evidence of system-app safety.
use crate::policy::Class;

#[derive(Debug, Clone, Copy)]
pub struct Evidence {
    pub system: bool,
    pub protected_role: bool,
    pub core_uid: bool,
    pub current_user: bool,
    pub single_uid_package: bool,
    pub signing_known: bool,
    pub role_probe_complete: bool,
    pub reviewed_nonessential: bool,
}
pub fn classify(e: Evidence) -> Class {
    if e.protected_role || e.core_uid {
        return Class::Critical;
    }
    if !e.current_user || !e.single_uid_package || !e.signing_known || !e.role_probe_complete {
        return Class::Unknown;
    }
    if e.system {
        if e.reviewed_nonessential { Class::ReviewedNonessential } else { Class::Unknown }
    } else { Class::User }
}
pub fn label(class: Class) -> &'static str {
    match class {
        Class::Critical => "Protected critical app",
        Class::Essential => "Protected essential app",
        Class::ReviewedNonessential => "Reviewed non-essential system app",
        Class::User => "User app; write capability unverified",
        Class::Unknown => "Review required; no automatic changes",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ordinary() -> Evidence { Evidence { system:false, protected_role:false, core_uid:false, current_user:true, single_uid_package:true, signing_known:true, role_probe_complete:true, reviewed_nonessential:false } }
    #[test] fn protected_role_wins() { assert_eq!(classify(Evidence{protected_role:true,..ordinary()}),Class::Critical); }
    #[test] fn core_uid_wins() { assert_eq!(classify(Evidence{core_uid:true,..ordinary()}),Class::Critical); }
    #[test] fn shared_uid_blocked() { assert_eq!(classify(Evidence{single_uid_package:false,..ordinary()}),Class::Unknown); }
    #[test] fn unknown_signature_blocked() { assert_eq!(classify(Evidence{signing_known:false,..ordinary()}),Class::Unknown); }
    #[test] fn other_user_blocked() { assert_eq!(classify(Evidence{current_user:false,..ordinary()}),Class::Unknown); }
    #[test] fn incomplete_role_scan_blocked() { assert_eq!(classify(Evidence{role_probe_complete:false,..ordinary()}),Class::Unknown); }
    #[test] fn system_flag_is_not_approval() { assert_eq!(classify(Evidence{system:true,..ordinary()}),Class::Unknown); }
    #[test] fn reviewed_system_requires_explicit_review() { assert_eq!(classify(Evidence{system:true,reviewed_nonessential:true,..ordinary()}),Class::ReviewedNonessential); }
    #[test] fn ordinary_app_candidate_only() { assert_eq!(classify(ordinary()),Class::User); }
}
