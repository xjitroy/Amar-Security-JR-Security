//! Aggregates OS-reported UID traffic buckets, not packets or endpoints.
pub fn totals(values:&[i64])->Option<(i64,i64)> {
    let (pairs, remainder)=values.as_chunks::<2>();
    if values.is_empty() || values.len()>40000 || !remainder.is_empty() {return None;}
    let (mut rx,mut tx)=(0i64,0i64);
    for pair in pairs{
        if pair[0]<0 || pair[1]<0{return None;}
        rx=rx.checked_add(pair[0])?;
        tx=tx.checked_add(pair[1])?;
    }
    Some((rx,tx))
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn aggregate(){assert_eq!(totals(&[5,8,12,2]),Some((17,10)));}
    #[test] fn no_buckets(){assert_eq!(totals(&[]),None);}
    #[test] fn zero_is_valid(){assert_eq!(totals(&[0,0]),Some((0,0)));}
    #[test] fn invalid(){for v in [&[1][..],&[-1,0],&[i64::MAX,0,1,0]]{assert_eq!(totals(v),None);}}
    #[test] fn oversized(){assert_eq!(totals(&vec![0;40002]),None);}
}

/// An advisory threshold for two comparable observed upload totals.
/// No assertion of malicious traffic, user intent, or full network coverage.
pub fn upload_review(previous:i64,recent:i64)->Option<&'static str>{
    if previous<0||recent<0{return None;}
    const MIN:i64=10*1024*1024;
    let elevated=recent.saturating_sub(previous)>=MIN &&
        (previous==0||recent/3>=previous);
    Some(if elevated{"Elevated observed upload; review usage"}else{"Configured upload increase threshold not met"})
}
#[cfg(test)]mod upload_tests{
    use super::*;
    #[test]fn increase(){assert_eq!(upload_review(1024,20*1024*1024),Some("Elevated observed upload; review usage"));}
    #[test]fn small(){assert_eq!(upload_review(0,1024),Some("Configured upload increase threshold not met"));}
    #[test]fn rejects_missing(){assert!(upload_review(-1,100).is_none());}
    #[test]fn extreme(){assert_eq!(upload_review(i64::MAX,i64::MAX),Some("Configured upload increase threshold not met"));}
}
