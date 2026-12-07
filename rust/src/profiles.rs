//! Advisory profiles only. No automatic writes or claims of measured battery savings.
use crate::policy::{Background, Desired};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile { Balanced, Intelligent, Maximum, Custom, Gaming, Work, Night }
impl Profile {
    pub fn parse(s:&str)->Option<Self> {
        match s { "Balanced"=>Some(Self::Balanced),"Intelligent"=>Some(Self::Intelligent),"Maximum"=>Some(Self::Maximum),"Custom"=>Some(Self::Custom),"Gaming"=>Some(Self::Gaming),"Work"=>Some(Self::Work),"Night"=>Some(Self::Night),_=>None }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct Evidence { pub protected:bool, pub system:bool, pub reviewed_system:bool, pub foreground_ms:Option<u64> }
pub fn advise(profile:Profile, package:&str, e:Evidence)->Desired {
    use Background::*;
    if e.protected || (e.system && !e.reviewed_system) { return Desired::default(); }
    if profile==Profile::Custom { return Desired::default(); }
    let named=crate::policy::suggestion(package,false);
    if named.background.is_some() {
        return Desired { background:named.background, notification:None };
    }
    let Some(use_ms)=e.foreground_ms else { return Desired::default(); };
    let minutes=use_ms/60_000;
    let background=match profile {
        Profile::Balanced => if minutes==0 { Some(Smart) } else { None },
        Profile::Intelligent => if minutes==0 { Some(Restricted) } else if minutes<5 { Some(Smart) } else { None },
        Profile::Maximum => if minutes<5 { Some(Restricted) } else { Some(Smart) },
        Profile::Gaming => if minutes==0 { Some(Smart) } else { None },
        Profile::Work => None,
        Profile::Night => if minutes==0 { Some(Restricted) } else { None },
        Profile::Custom => None,
    };
    Desired { background, notification:None }
}
pub fn describe(d:Desired)-> &'static str {
    match d.background { Some(Background::Allow)=>"Always Allow",Some(Background::Smart)=>"Smart Control",Some(Background::Restricted)=>"Restricted",None=>"Keep unchanged" }
}
#[cfg(test)] mod tests {
    use super::*;
    fn ordinary()->Evidence{Evidence{protected:false,system:false,reviewed_system:false,foreground_ms:Some(0)}}
    #[test] fn protected_first(){assert_eq!(advise(Profile::Maximum,"com.example.app",Evidence{protected:true,..ordinary()}),Desired::default());}
    #[test] fn system_review_required(){assert_eq!(advise(Profile::Maximum,"com.example.app",Evidence{system:true,..ordinary()}),Desired::default());}
    #[test] fn unknown_usage_never_zero(){assert_eq!(advise(Profile::Intelligent,"com.example.app",Evidence{foreground_ms:None,..ordinary()}),Desired::default());}
    #[test] fn preserves_notifications(){for p in [Profile::Balanced,Profile::Intelligent,Profile::Maximum,Profile::Custom]{assert_eq!(advise(p,"com.facebook.orca",ordinary()).notification,None);}}
    #[test] fn known_whatsapp(){assert_eq!(advise(Profile::Maximum,"com.whatsapp",ordinary()).background,Some(Background::Allow));}
    #[test] fn maximum_differs_from_balanced(){assert_eq!(advise(Profile::Balanced,"com.example.app",ordinary()).background,Some(Background::Smart));assert_eq!(advise(Profile::Maximum,"com.example.app",ordinary()).background,Some(Background::Restricted));}
    #[test] fn contextual_profiles(){assert_eq!(advise(Profile::Gaming,"com.example.app",ordinary()).background,Some(Background::Smart));assert_eq!(advise(Profile::Night,"com.example.app",ordinary()).background,Some(Background::Restricted));assert_eq!(advise(Profile::Work,"com.example.app",ordinary()).background,None);}
    #[test] fn custom_has_no_automatic_policy(){assert_eq!(advise(Profile::Custom,"com.example.app",ordinary()),Desired::default());}
}

/// Convert only explicit allow/restrict advice to the supported AOSP
/// operation. Smart Control is OEM-specific, never translated to ignore.
pub fn aosp_target(d:Desired)->Option<&'static str>{
    match d.background{
        Some(Background::Allow)=>Some("allow"),
        Some(Background::Restricted)=>Some("ignore"),
        _=>None,
    }
}
#[cfg(test)]
mod aosp_tests{
    use super::*;
    #[test] fn smart_is_not_aosp_ignore(){assert_eq!(aosp_target(Desired{background:Some(Background::Smart),notification:None}),None);}
    #[test] fn typed_restrict(){assert_eq!(aosp_target(Desired{background:Some(Background::Restricted),notification:None}),Some("ignore"));}
    #[test] fn preserve(){assert_eq!(aosp_target(Desired::default()),None);}
}
