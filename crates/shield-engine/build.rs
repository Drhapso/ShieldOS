use std::path::Path;

fn main() {
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR set by cargo");
    let rules_src = Path::new("../../rules/default_rules.json");
    let intel_src = Path::new("../../rules/threat_intel.json");

    println!("cargo:rerun-if-changed={}", rules_src.display());
    println!("cargo:rerun-if-changed={}", intel_src.display());

    mask_file(rules_src, &Path::new(&out_dir).join("default_rules.bin"));
    mask_file(intel_src, &Path::new(&out_dir).join("threat_intel.bin"));
}

fn mask_file(src: &Path, dst: &Path) {
    let mut bytes = std::fs::read(src).expect("rules json must exist");
    for b in &mut bytes {
        *b ^= 0x5A;
    }
    std::fs::write(dst, bytes).expect("failed to write masked rules");
}
