//! Only explicitly selected ordinary apps with complete local eligibility evidence.
#[derive(Clone, Copy, Debug)]
pub struct Evidence {
    pub system: bool,
    pub protected_role: bool,
    pub roles_complete: bool,
    pub current_user: bool,
    pub single_uid: bool,
    pub identity_matches: bool,
}
pub fn eligible(e: Evidence)->bool {
    !e.system && !e.protected_role && e.roles_complete && e.current_user &&
        e.single_uid && e.identity_matches
}
#[cfg(test)]
mod tests {
    use super::*;
    fn good()->Evidence { Evidence{system:false,protected_role:false,roles_complete:true,current_user:true,single_uid:true,identity_matches:true} }
    #[test] fn ordinary(){assert!(eligible(good()));}
    #[test] fn rejects_system(){assert!(!eligible(Evidence{system:true,..good()}));}
    #[test] fn rejects_protected(){assert!(!eligible(Evidence{protected_role:true,..good()}));}
    #[test] fn rejects_incomplete(){assert!(!eligible(Evidence{roles_complete:false,..good()}));}
    #[test] fn rejects_other_profile(){assert!(!eligible(Evidence{current_user:false,..good()}));}
    #[test] fn rejects_shared_uid(){assert!(!eligible(Evidence{single_uid:false,..good()}));}
    #[test] fn rejects_identity_change(){assert!(!eligible(Evidence{identity_matches:false,..good()}));}
}
