//! A proxy under test and the folder it writes to: the folder goes when the proxy does, also when
//! the test fails.

use std::ops::Deref;
use std::path::Path;

use proxy::RunningProxy;
use tempfile::TempDir;

pub struct ProxyInFolder {
    proxy: RunningProxy,
    folder: TempDir,
}

impl ProxyInFolder {
    pub const fn new(proxy: RunningProxy, folder: TempDir) -> Self {
        Self { proxy, folder }
    }

    pub fn folder(&self) -> &Path {
        self.folder.path()
    }

    pub async fn shutdown(self) {
        self.proxy.shutdown().await;
    }
}

impl Deref for ProxyInFolder {
    type Target = RunningProxy;

    fn deref(&self) -> &RunningProxy {
        &self.proxy
    }
}
