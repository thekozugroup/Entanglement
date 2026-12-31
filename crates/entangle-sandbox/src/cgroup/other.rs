//! The types of [`crate::cgroup`] on systems without control groups. No value
//! of them exists.

use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;

use super::{Controllers, GroupLimits};
use crate::error::SandboxError;

/// The parent of the groups.
#[derive(Debug)]
pub struct GroupParent(Infallible);

impl GroupParent {
    /// What the groups can limit.
    pub fn controllers(&self) -> Controllers {
        match self.0 {}
    }

    /// Make a group.
    pub fn create(self: &Arc<Self>, _: &GroupLimits) -> Result<InvocationGroup, SandboxError> {
        match self.0 {}
    }
}

/// The group of one invocation.
#[derive(Debug)]
pub struct InvocationGroup(Infallible);

impl InvocationGroup {
    /// The child's way into the group.
    pub fn entry(&self) -> Result<GroupEntry, SandboxError> {
        match self.0 {}
    }

    /// The limits.
    pub fn limits(&self) -> &GroupLimits {
        match self.0 {}
    }

    /// End every process.
    pub fn kill(&self) {
        match self.0 {}
    }

    /// Ignore `SIGTTOU` in this process.
    pub fn ignore_sigttou(&self) {
        match self.0 {}
    }

    /// Wait until the processor time is used up.
    pub async fn cpu_exceeded(&self) -> Result<(), SandboxError> {
        match self.0 {}
    }

    /// Whether the processor time is used up.
    pub fn cpu_used_up(&self) -> bool {
        match self.0 {}
    }

    /// How many processes the kernel ended at the memory limit.
    pub fn oom_kills(&self) -> u64 {
        match self.0 {}
    }

    /// End every process and remove the group.
    pub async fn close(self) {
        match self.0 {}
    }
}

/// The child's way into a group.
#[derive(Debug)]
pub struct GroupEntry(Infallible);

impl GroupEntry {
    pub(crate) fn join(&self) -> std::io::Result<()> {
        match self.0 {}
    }
}

/// Always `false`.
pub fn overlaps_mount(_: &Path) -> bool {
    false
}
