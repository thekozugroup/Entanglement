//! [`SessionGroup`] on systems without control groups. No value of it exists.

use anyhow::Result;
use entangle_sandbox::InvocationGroup;
use std::convert::Infallible;

/// The control group of a running session.
#[derive(Debug)]
pub(crate) struct SessionGroup(Infallible);

impl SessionGroup {
    pub(crate) async fn start(_: Option<InvocationGroup>) -> Result<Option<Self>> {
        Ok(None)
    }

    pub(crate) async fn agent_started(&mut self, _: u32) {
        match self.0 {}
    }

    pub(super) async fn over(&mut self) {
        match self.0 {}
    }

    pub(crate) async fn end(&mut self) -> Option<String> {
        match self.0 {}
    }

    pub(crate) fn killed_at_cpu_limit(&self, _: i32) -> Option<String> {
        match self.0 {}
    }

    pub(crate) async fn close(self) -> Option<String> {
        match self.0 {}
    }
}
