fn main() {
    assert!(amar_yara_qualification::self_check());
    println!("YARA-X {}: local synthetic fixture passed; not a malware detection benchmark", yara_x::VERSION);
}
