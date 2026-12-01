use std::sync::OnceLock;

use hickory_resolver::{Resolver, TokioResolver};
use tokio::runtime::Runtime;

pub fn shared() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("shared tokio runtime")
    })
}

pub fn resolver() -> &'static TokioResolver {
    static RESOLVER: OnceLock<TokioResolver> = OnceLock::new();
    RESOLVER.get_or_init(|| {
        Resolver::builder_tokio()
            .expect("system DNS configuration")
            .build()
            .expect("DNS resolver")
    })
}
