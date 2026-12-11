fn main() {
    // Same look on every OS.
    let config = slint_build::CompilerConfiguration::new().with_style("fluent-dark".into());
    if let Err(e) = slint_build::compile_with_config("ui/app.slint", config) {
        eprintln!("slint compilation failed: {e}");
        std::process::exit(1);
    }
}
