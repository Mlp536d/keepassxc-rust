fn main() {
    // Same look on every OS.
    let config = slint_build::CompilerConfiguration::new().with_style("fluent-dark".into());
    if let Err(e) = slint_build::compile_with_config("ui/app.slint", config) {
        eprintln!("slint compilation failed: {e}");
        std::process::exit(1);
    }

    // Windows: application icon and version information in the .exe.
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../packaging/windows/keepassxc-rust.ico");
        res.set("ProductName", "KeePassXC-Rust");
        res.set("FileDescription", "KeePassXC-Rust - gestionnaire de mots de passe");
        res.set(
            "LegalCopyright",
            "GPL-3.0 - KeePassXC Team and KeePassXC-Rust contributors",
        );
        if let Err(e) = res.compile() {
            println!("cargo:warning=could not embed the Windows icon: {e}");
        }
    }
}
