fn main() {
    println!("cargo:rerun-if-env-changed=NOVA_API_BASE");
    println!("cargo:rerun-if-env-changed=NOVA_LOCAL_DOMAIN");
}
