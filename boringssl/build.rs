fn main() {
    // kmr-crypto-boring links the C++ BoringSSL objects and always needs
    // libc++abi. pif-common only needs it when the soter-crypto feature compiles
    // openssl; emitting the directive otherwise leaves version-less libc++abi
    // imports (e.g. __sF) undefined in cdylibs that never used any C++ (the
    // zygisk payload), which breaks the zygisk daemon's builtin linker preload
    // ("not preloaded").
    let needs_cxx = std::env::var("CARGO_PKG_NAME").as_deref() == Ok("kmr-crypto-boring")
        || std::env::var_os("CARGO_FEATURE_SOTER_CRYPTO").is_some();
    if needs_cxx {
        println!("cargo:rustc-link-lib=static:-bundle=c++abi");
    }
}
