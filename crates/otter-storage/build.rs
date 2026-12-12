//! Builds SQLCipher with LibTomCrypt so the storage layer has no OpenSSL
//! dependency on any platform.
//!
//! This is the native counterpart of the recipe documented by `sqlcipher-src`:
//! compile the amalgamation with `SQLITE_HAS_CODEC` and
//! `SQLCIPHER_CRYPTO_LIBTOMCRYPT`, and compile every LibTomCrypt unit with
//! `LTC_SOURCE` and its default configuration into the same archive.

use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    build_sqlcipher()
}

fn build_sqlcipher() -> Result<(), Box<dyn Error>> {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").ok_or("OUT_DIR is not set")?);
    // Copy the sources so deep registry paths stay short on Windows.
    let dir = out_dir.join("sqlcipher-src");
    copy_tree(sqlcipher_src::source_dir(), &dir)?;
    let include = dir.join(sqlcipher_src::LIBTOMCRYPT_INCLUDE_DIR);

    let mut libtomcrypt = cc::Build::new();
    libtomcrypt
        .include(&include)
        .define("LTC_SOURCE", None)
        .warnings(false)
        .cargo_metadata(false);
    for source in sqlcipher_src::LIBTOMCRYPT_SOURCES {
        libtomcrypt.file(dir.join(source));
    }
    let libtomcrypt_objects = libtomcrypt.compile_intermediates();

    let mut sqlcipher = cc::Build::new();
    sqlcipher
        .file(dir.join(sqlcipher_src::SOURCE_FILE))
        .include(&dir)
        .include(&include)
        .define("SQLITE_CORE", None)
        .define("SQLITE_THREADSAFE", "1")
        .define("SQLITE_DEFAULT_FOREIGN_KEYS", "1")
        .define("SQLITE_HAS_CODEC", None)
        .define("SQLCIPHER_CRYPTO_LIBTOMCRYPT", None)
        .define("SQLITE_TEMP_STORE", "2")
        .define("SQLITE_EXTRA_INIT", "sqlcipher_extra_init")
        .define("SQLITE_EXTRA_SHUTDOWN", "sqlcipher_extra_shutdown")
        .define("HAVE_STDINT_H", "1")
        // SQLCipher's log sink would print HMAC failures and other internals to
        // stderr. A password manager should not emit database diagnostics.
        .define("SQLCIPHER_OMIT_LOG", None)
        .define("SQLCIPHER_OMIT_LOG_DEVICE", None)
        .define("SQLCIPHER_OMIT_DEFAULT_LOGGING", None)
        .objects(libtomcrypt_objects)
        .warnings(false)
        .cargo_metadata(false);
    sqlcipher.compile("sqlcipher");

    // `libsqlite3-sys` with the `sqlcipher` feature links `sqlcipher` from the
    // native search path. The archive in `OUT_DIR` is the only candidate.
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    Ok(())
}

fn copy_tree(from: &Path, to: &Path) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}
