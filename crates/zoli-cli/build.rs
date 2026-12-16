//! Rebuild when the release version embedded via `option_env!` changes.

fn main() {
    println!("cargo:rerun-if-env-changed=ZOLI_RELEASE_VERSION");
}
