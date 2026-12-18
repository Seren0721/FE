fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" {
        if target_env == "msvc" {
            // Windows MSVC defaults to a 1 MiB main-thread stack; reserve 8 MiB to match macOS/Linux.
            println!("cargo:rustc-link-arg=/STACK:8388608");
        } else if target_env == "gnu" {
            println!("cargo:rustc-link-arg=-Wl,--stack,8388608");
        }
    }
}
