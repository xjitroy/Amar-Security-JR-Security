//! Pure policy planning. Never writes Android state.
use std::collections::{BTreeMap, BTreeSet};
#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct AppKey { pub user: u32, pub package: String, pub uid: u32, pub signing_digest: String }
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Background { Allow, Smart, Restricted }
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Capability { Supported, Partial, Unsupported, Untested }
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Class { User, Critical, Essential, ReviewedNonessential, Unknown }
#[derive(Debug, Clone)]
pub struct State {
    pub key: AppKey, pub background: Option<Background>, pub notification: Option<bool>,
    pub class: Class, pub hard_protected: bool, pub scope_verified: bool,
    pub identity_verified: bool, pub system_inclusion_approved: bool,
    pub background_capability: Capability, pub notification_capability: Capability,
}
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq)]
pub struct Desired { pub background: Option<Background>, pub notification: Option<bool> }
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Setting { Background(Background), Notification(bool) }
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Field { Background, Notification }
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Reason { WrongUser, Protected, UnknownIdentity, UnverifiedScope, SystemReview, InclusionNotApproved, CapabilityUnverified, OriginalUnknown, MissingTarget, DuplicateTarget }
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Change { pub key: AppKey, pub before: Setting, pub after: Setting }
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Exclusion { pub key: AppKey, pub field: Field, pub reason: Reason }
#[derive(Debug, Default)]
pub struct Plan { pub changes: Vec<Change>, pub exclusions: Vec<Exclusion> }
fn blocked(s: &State, user: u32, cap: Capability) -> Option<Reason> {
    if s.key.user != user { Some(Reason::WrongUser) }
    else if s.hard_protected || matches!(s.class, Class::Critical | Class::Essential) { Some(Reason::Protected) }
    else if !s.identity_verified || s.key.signing_digest.is_empty() { Some(Reason::UnknownIdentity) }
    else if !s.scope_verified { Some(Reason::UnverifiedScope) }
    else if s.class == Class::Unknown { Some(Reason::SystemReview) }
    else if s.class == Class::ReviewedNonessential && !s.system_inclusion_approved { Some(Reason::InclusionNotApproved) }
    else if cap != Capability::Supported { Some(Reason::CapabilityUnverified) } else { None }
}
pub fn preview(states: &[State], desired: &BTreeMap<AppKey, Desired>, user: u32) -> Plan {
    let mut plan = Plan::default();
    let mut duplicate = BTreeSet::new();
    let mut index = BTreeMap::new();
    for s in states { if index.insert(&s.key, s).is_some() { duplicate.insert(&s.key); } }
    for (key, target) in desired {
        for (field, after) in [(Field::Background, target.background.map(Setting::Background)), (Field::Notification, target.notification.map(Setting::Notification))] {
            let Some(after) = after else { continue };
            let mut exclude = |reason| plan.exclusions.push(Exclusion { key: key.clone(), field, reason });
            if duplicate.contains(key) { exclude(Reason::DuplicateTarget); continue; }
            let Some(s) = index.get(key) else { exclude(Reason::MissingTarget); continue; };
            let (cap, before) = match field {
                Field::Background => (s.background_capability, s.background.map(Setting::Background)),
                Field::Notification => (s.notification_capability, s.notification.map(Setting::Notification)),
            };
            if let Some(reason) = blocked(s, user, cap) { exclude(reason); continue; }
            let Some(before) = before else { exclude(Reason::OriginalUnknown); continue; };
            if before != after { plan.changes.push(Change { key: key.clone(), before, after }); }
        }
    }
    plan
}
/// Names are policy hints, never identity or permission evidence.
pub fn suggestion(package: &str, approved_nonessential: bool) -> Desired {
    use Background::*;
    match package {
        "com.whatsapp" | "com.whatsapp.w4b" | "org.thoughtcrime.securesms" | "com.google.android.apps.messaging" => Desired { background: Some(Allow), notification: Some(true) },
        "com.facebook.orca" => Desired { background: Some(Restricted), notification: Some(true) },
        "org.telegram.messenger" => Desired { background: Some(Smart), notification: Some(true) },
        _ if approved_nonessential => Desired { background: Some(Restricted), notification: None },
        _ => Desired::default(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> State { State { key: AppKey { user: 0, package: "com.example.fixture".into(), uid: 10234, signing_digest: "fixture".into() }, background: Some(Background::Smart), notification: Some(true), class: Class::User, hard_protected: false, scope_verified: true, identity_verified: true, system_inclusion_approved: false, background_capability: Capability::Supported, notification_capability: Capability::Supported } }
    fn plan(s: State) -> Plan { let d = BTreeMap::from([(s.key.clone(), Desired { background: Some(Background::Restricted), notification: None })]); preview(&[s], &d, 0) }
    #[test] fn ordinary_app() { assert_eq!(plan(fixture()).changes.len(), 1); }
    #[test] fn critical_blocked() { let mut s=fixture(); s.class=Class::Critical; assert_eq!(plan(s).exclusions[0].reason, Reason::Protected); }
    #[test] fn approved_system() { let mut s=fixture(); s.class=Class::ReviewedNonessential; assert_eq!(plan(s.clone()).exclusions[0].reason, Reason::InclusionNotApproved); s.system_inclusion_approved=true; assert_eq!(plan(s).changes.len(),1); }
    #[test] fn unknown_scope() { let mut s=fixture(); s.scope_verified=false; assert_eq!(plan(s).exclusions[0].reason, Reason::UnverifiedScope); }
    #[test] fn unknown_identity() { let mut s=fixture(); s.identity_verified=false; assert_eq!(plan(s).exclusions[0].reason, Reason::UnknownIdentity); }
    #[test] fn untested_capability() { let mut s=fixture(); s.background_capability=Capability::Untested; assert_eq!(plan(s).exclusions[0].reason, Reason::CapabilityUnverified); }
    #[test] fn unknown_before() { let mut s=fixture(); s.background=None; assert_eq!(plan(s).exclusions[0].reason, Reason::OriginalUnknown); }
    #[test] fn other_user() { let mut s=fixture(); s.key.user=10; assert_eq!(plan(s).exclusions[0].reason, Reason::WrongUser); }
    #[test] fn messenger() { assert_eq!(suggestion("com.facebook.orca",false),Desired{background:Some(Background::Restricted),notification:Some(true)}); }
    #[test] fn preserve_notifications() { assert_eq!(suggestion("com.example.fixture",true).notification,None); }
    #[test] fn duplicate_rejected() { let s=fixture(); let d=BTreeMap::from([(s.key.clone(),Desired{background:Some(Background::Restricted),notification:None})]); assert_eq!(preview(&[s.clone(),s],&d,0).exclusions[0].reason,Reason::DuplicateTarget); }
}
