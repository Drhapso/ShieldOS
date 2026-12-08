fn main() {
    println!("cargo:rerun-if-changed=assets/shieldos.ico");
    println!("cargo:rerun-if-changed=assets/shieldos.png");

    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/shieldos.ico");
        res.set("ProductName", "ShieldOS");
        res.set("FileDescription", "ShieldOS Minimalist Malware Scanner");
        res.compile().expect("failed to compile Windows icon resource");
    }
}
