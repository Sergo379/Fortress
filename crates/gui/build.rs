fn main() {
    println!("cargo:rerun-if-changed=ui/icons/fortress.res");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        let resource =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui/icons/fortress.res");
        println!(
            "cargo:rustc-link-arg-bin=fortress-gui={}",
            resource.display()
        );
    }
}
