fn main() {
    #[cfg(target_os = "macos")]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        let bridge = "src/appkit/observe/bridge.m";
        println!("cargo:rerun-if-changed={bridge}");
        cc::Build::new()
            .file(bridge)
            .flag("-fobjc-arc")
            .flag("-fblocks")
            .compile("korei_window_observer");
        for framework in [
            "ScreenCaptureKit",
            "CoreMedia",
            "CoreVideo",
            "CoreGraphics",
            "Foundation",
        ] {
            println!("cargo:rustc-link-lib=framework={framework}");
        }
    }
}
