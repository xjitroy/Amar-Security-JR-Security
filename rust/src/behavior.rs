//! Explicit review thresholds, not proof of malware.
//! Negative numbers denote unavailable observations.
pub fn flags(service_ms:i64, background_bytes:i64, posts:i64, observed_ms:i64)->i32 {
    let long_service=service_ms>=7_200_000;
    let heavy_data=background_bytes>=100*1024*1024;
    let frequent_posts=observed_ms>=3_600_000 && posts>=20 &&
        (posts as i128)*3_600_000 >= (observed_ms as i128)*20;
    i32::from(long_service) | (i32::from(heavy_data)<<1) |
        (i32::from(frequent_posts)<<2) | (i32::from(long_service && heavy_data)<<3)
}
/// Rate needs a compatible charged-period observation of at least two hours.
pub fn battery_rate(mah:f64, duration_ms:i64)->Option<f64>{
    if !mah.is_finite() || !(0.0..=100_000.0).contains(&mah) || !(7_200_000..=2_592_000_000).contains(&duration_ms){return None;}
    Some(mah*3_600_000.0/duration_ms as f64)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn missing_never_flagged(){assert_eq!(flags(-1,-1,-1,-1),0);}
    #[test] fn long_service_and_data(){assert_eq!(flags(7_200_000,104_857_600,0,3_600_000),11);}
    #[test] fn rate_window(){assert_eq!(flags(0,0,100,60_000),0);assert_eq!(flags(0,0,20,3_600_000),4);}
    #[test] fn battery(){assert_eq!(battery_rate(100.0,7_200_000),Some(50.0));assert!(battery_rate(100.0,3_600_000).is_none());assert!(battery_rate(f64::NAN,7_200_000).is_none());}
}
