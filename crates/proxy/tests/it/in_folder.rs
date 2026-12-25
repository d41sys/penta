//! A proxy under test and the folder it writes to: the folder goes when the proxy does, also when
//! the test fails.

use std::ops::Deref;

use proxy::RunningProxy;
use tempfile::TempDir;

pub struct ProxyInFolder {
    proxy: RunningProxy,
    _folder: TempDir,
}

impl ProxyInFolder {
    pub const fn new(proxy: RunningProxy, folder: TempDir) -> Self {
        Self {
            proxy,
            _folder: folder,
        }
    }

    pub fn shutdown(self) {
        self.proxy.shutdown();
    }
}

impl Deref for ProxyInFolder {
    type Target = RunningProxy;

    fn deref(&self) -> &RunningProxy {
        &self.proxy
    }
}
