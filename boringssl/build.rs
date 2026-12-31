fn main() {
    // openssl (soter-crypto feature) is the only thing that needs libc++abi.
    // Emit the -bundle directive only when that feature is actually compiled;
    // otherwise the directive leaves version-less libc++abi imports (e.g. __sF)
    // undefined in cdylibs that never used any C++ (the zygisk payload), which
    // breaks the zygisk daemon's builtin linker preload ("not preloaded").
    if std::env::var_os("CARGO_FEATURE_SOTER_CRYPTO").is_some() {
        println!("cargo:rustc-link-lib=static:-bundle=c++abi");
    }
}
