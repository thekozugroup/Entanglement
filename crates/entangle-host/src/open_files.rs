//! The guest's `wasi:filesystem/types`, with a limit on open files.
//!
//! Each file or directory that a guest opens is a descriptor of the daemon's
//! process, which its sockets, its other plugins and its own files need too.
//! [`crate::engine::HostEngine`] therefore links this interface over
//! wasmtime-wasi's: every call is delegated to wasmtime-wasi unchanged, except
//! that `open-at` fails with `insufficient-memory` while the instance has
//! [`MAX_OPEN_FILES`] files and directories open.
//!
//! The directories of its storage grants count, since each is open for as long
//! as the instance lives. A stream made from a file keeps the file open after
//! the guest dropped the file itself, so what counts is whether the file is
//! still open, not whether the guest has a handle for it. A directory listing
//! holds no descriptor: it is read as a whole.

use crate::state::HostState;
use std::any::Any;
use std::sync::{Arc, Weak};
use wasmtime::component::Resource;
use wasmtime_wasi::p2::bindings::filesystem::types::{
    self, Advice, Descriptor, DescriptorFlags, DescriptorStat, DescriptorType, DirectoryEntry,
    DirectoryEntryStream, ErrorCode, Filesize, HostDescriptor, HostDirectoryEntryStream,
    MetadataHashValue, NewTimestamp, OpenFlags, PathFlags,
};
use wasmtime_wasi::p2::{DynInputStream, DynOutputStream, FsError, FsResult};
use wasmtime_wasi::WasiView;

/// Most files and directories, together, that one instance may have open.
pub const MAX_OPEN_FILES: usize = 256;

/// The files and directories an instance has open. Entries of closed ones stay
/// until the limit is reached.
#[derive(Debug, Default)]
pub(crate) struct OpenFiles {
    /// The directories of its storage grants.
    preopened: usize,
    opened: Vec<Weak<dyn Any + Send + Sync>>,
}

impl OpenFiles {
    pub(crate) fn with_preopened(preopened: usize) -> Self {
        Self {
            preopened,
            opened: Vec::new(),
        }
    }

    fn full(&mut self) -> bool {
        let room = MAX_OPEN_FILES.saturating_sub(self.preopened);
        if self.opened.len() >= room {
            self.opened.retain(|file| file.strong_count() > 0);
        }
        self.opened.len() >= room
    }

    fn add(&mut self, opened: &Descriptor) {
        self.opened.push(match opened {
            Descriptor::File(f) => Arc::downgrade(&f.file) as _,
            Descriptor::Dir(d) => Arc::downgrade(&d.dir) as _,
        });
    }
}

impl types::Host for HostState {
    fn convert_error_code(&mut self, err: FsError) -> wasmtime::Result<ErrorCode> {
        types::Host::convert_error_code(&mut self.ctx(), err)
    }

    fn filesystem_error_code(
        &mut self,
        err: Resource<anyhow::Error>,
    ) -> wasmtime::Result<Option<ErrorCode>> {
        types::Host::filesystem_error_code(&mut self.ctx(), err)
    }
}

/// The calls of `descriptor` that open nothing.
macro_rules! delegate {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {$(
        async fn $name(&mut self, this: Resource<Descriptor>, $($arg: $ty),*) -> $ret {
            HostDescriptor::$name(&mut self.ctx(), this, $($arg),*).await
        }
    )*};
}

impl HostDescriptor for HostState {
    async fn open_at(
        &mut self,
        this: Resource<Descriptor>,
        path_flags: PathFlags,
        path: String,
        open_flags: OpenFlags,
        flags: DescriptorFlags,
    ) -> FsResult<Resource<Descriptor>> {
        if self.files.full() {
            tracing::debug!(
                plugin = %self.plugin_id,
                "file not opened: {MAX_OPEN_FILES} are open"
            );
            return Err(ErrorCode::InsufficientMemory.into());
        }
        let mut wasi = self.ctx();
        let opened =
            HostDescriptor::open_at(&mut wasi, this, path_flags, path, open_flags, flags).await?;
        self.files.add(self.table.get(&opened)?);
        Ok(opened)
    }

    delegate! {
        advise(offset: Filesize, len: Filesize, advice: Advice) -> FsResult<()>;
        sync_data() -> FsResult<()>;
        get_flags() -> FsResult<DescriptorFlags>;
        get_type() -> FsResult<DescriptorType>;
        set_size(size: Filesize) -> FsResult<()>;
        set_times(accessed: NewTimestamp, modified: NewTimestamp) -> FsResult<()>;
        read(len: Filesize, offset: Filesize) -> FsResult<(Vec<u8>, bool)>;
        write(buf: Vec<u8>, offset: Filesize) -> FsResult<Filesize>;
        read_directory() -> FsResult<Resource<DirectoryEntryStream>>;
        sync() -> FsResult<()>;
        create_directory_at(path: String) -> FsResult<()>;
        stat() -> FsResult<DescriptorStat>;
        stat_at(flags: PathFlags, path: String) -> FsResult<DescriptorStat>;
        set_times_at(
            flags: PathFlags, path: String, accessed: NewTimestamp, modified: NewTimestamp
        ) -> FsResult<()>;
        link_at(
            flags: PathFlags, path: String, new_dir: Resource<Descriptor>, new_path: String
        ) -> FsResult<()>;
        readlink_at(path: String) -> FsResult<String>;
        remove_directory_at(path: String) -> FsResult<()>;
        rename_at(
            path: String, new_dir: Resource<Descriptor>, new_path: String
        ) -> FsResult<()>;
        symlink_at(target: String, path: String) -> FsResult<()>;
        unlink_file_at(path: String) -> FsResult<()>;
        is_same_object(other: Resource<Descriptor>) -> wasmtime::Result<bool>;
        metadata_hash() -> FsResult<MetadataHashValue>;
        metadata_hash_at(flags: PathFlags, path: String) -> FsResult<MetadataHashValue>;
    }

    fn read_via_stream(
        &mut self,
        this: Resource<Descriptor>,
        offset: Filesize,
    ) -> FsResult<Resource<DynInputStream>> {
        HostDescriptor::read_via_stream(&mut self.ctx(), this, offset)
    }

    fn write_via_stream(
        &mut self,
        this: Resource<Descriptor>,
        offset: Filesize,
    ) -> FsResult<Resource<DynOutputStream>> {
        HostDescriptor::write_via_stream(&mut self.ctx(), this, offset)
    }

    fn append_via_stream(
        &mut self,
        this: Resource<Descriptor>,
    ) -> FsResult<Resource<DynOutputStream>> {
        HostDescriptor::append_via_stream(&mut self.ctx(), this)
    }

    fn drop(&mut self, this: Resource<Descriptor>) -> wasmtime::Result<()> {
        HostDescriptor::drop(&mut self.ctx(), this)
    }
}

impl HostDirectoryEntryStream for HostState {
    async fn read_directory_entry(
        &mut self,
        this: Resource<DirectoryEntryStream>,
    ) -> FsResult<Option<DirectoryEntry>> {
        HostDirectoryEntryStream::read_directory_entry(&mut self.ctx(), this).await
    }

    fn drop(&mut self, this: Resource<DirectoryEntryStream>) -> wasmtime::Result<()> {
        HostDirectoryEntryStream::drop(&mut self.ctx(), this)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{Preopen, WasiGrants};
    use crate::engine::HostEngine;
    use crate::state::{guest_store, ResourceLimits};
    use entangle_types::{plugin_id::PluginId, tier::Tier};
    use wasmtime::component::Component;
    use wasmtime_wasi::p2::bindings::filesystem::preopens;
    use wasmtime_wasi::p2::bindings::io::streams::HostInputStream;

    /// Exports `fill`: opens the first preopened directory again and again
    /// until a call fails or 1000 are open, and returns how many were opened
    /// and the error code.
    const GUEST: &str = r#"(component
      (type $ec' (enum "access" "would-block" "already" "bad-descriptor" "busy" "deadlock"
        "quota" "exist" "file-too-large" "illegal-byte-sequence" "in-progress" "interrupted"
        "invalid" "io" "is-directory" "loop" "too-many-links" "message-size" "name-too-long"
        "no-device" "no-entry" "no-lock" "insufficient-memory" "insufficient-space"
        "not-directory" "not-empty" "not-recoverable" "unsupported" "no-tty"
        "no-such-device" "overflow" "not-permitted" "pipe" "read-only" "invalid-seek"
        "text-file-busy" "cross-device"))
      (import "wasi:filesystem/types@0.2.0" (instance $types
        (export "descriptor" (type $d (sub resource)))
        (alias outer 1 $ec' (type $e')) (export "error-code" (type $e (eq $e')))
        (type $pf' (flags "symlink-follow")) (export "path-flags" (type $pf (eq $pf')))
        (type $of' (flags "create" "directory" "exclusive" "truncate"))
        (export "open-flags" (type $of (eq $of')))
        (type $df' (flags "read" "write" "file-integrity-sync" "data-integrity-sync"
          "requested-write-sync" "mutate-directory"))
        (export "descriptor-flags" (type $df (eq $df')))
        (export "[method]descriptor.open-at" (func (param "self" (borrow $d))
          (param "path-flags" $pf) (param "path" string) (param "open-flags" $of)
          (param "flags" $df) (result (result (own $d) (error $e)))))))
      (alias export $types "descriptor" (type $descriptor))
      (import "wasi:filesystem/preopens@0.2.0" (instance $preopens
        (alias outer 1 $descriptor (type $d')) (export "descriptor" (type $d (eq $d')))
        (export "get-directories" (func (result (list (tuple (own $d) string)))))))

      (core module $memory
        (memory (export "memory") 1)
        (global $free (mut i32) (i32.const 1024))
        (func (export "realloc") (param i32 i32 i32 i32) (result i32)
          (global.get $free)
          (global.set $free (i32.and (i32.const -8)
            (i32.add (i32.const 7) (i32.add (global.get $free) (local.get 3))))))
        (data (i32.const 64) "."))
      (core instance $mem (instantiate $memory))
      (core func $dirs (canon lower (func $preopens "get-directories")
        (memory (core memory $mem "memory")) (realloc (core func $mem "realloc"))))
      (core func $open (canon lower (func $types "[method]descriptor.open-at")
        (memory (core memory $mem "memory"))))
      (core module $m
        (import "host" "memory" (memory 1))
        (import "host" "dirs" (func $dirs (param i32)))
        (import "host" "open" (func $open (param i32 i32 i32 i32 i32 i32 i32)))
        (func (export "fill") (result i32)
          (local $n i32) (local $dir i32)
          (call $dirs (i32.const 0))
          (local.set $dir (i32.load (i32.load (i32.const 0))))
          (i32.store (i32.const 20) (i32.const -1))
          (block $done
            (loop $next
              ;; "." as a directory, to read.
              (call $open (local.get $dir) (i32.const 0) (i32.const 64) (i32.const 1)
                (i32.const 2) (i32.const 1) (i32.const 0))
              (if (i32.load8_u (i32.const 0))
                (then
                  (i32.store (i32.const 20) (i32.load8_u (i32.const 4)))
                  (br $done)))
              (local.set $n (i32.add (local.get $n) (i32.const 1)))
              (br_if $next (i32.lt_u (local.get $n) (i32.const 1000)))))
          (i32.store (i32.const 16) (local.get $n))
          (i32.const 16)))
      (core instance $i (instantiate $m (with "host" (instance
        (export "memory" (memory $mem "memory"))
        (export "dirs" (func $dirs))
        (export "open" (func $open))))))
      (func (export "fill") (result (tuple u32 u32))
        (canon lift (core func $i "fill") (memory (core memory $mem "memory")))))"#;

    fn state(dir: &std::path::Path) -> HostState {
        let id: PluginId = "aabbccddeeff00112233445566778899/files@0.1.0"
            .parse()
            .unwrap();
        let grants = WasiGrants {
            preopens: vec![Preopen {
                host: dir.to_path_buf(),
                guest: "/data".into(),
                writable: true,
            }],
            ..WasiGrants::default()
        };
        let limits = ResourceLimits::default();
        HostState::with_capabilities(id, Tier::Pure, limits, &grants, None, None).unwrap()
    }

    #[tokio::test]
    async fn an_instance_has_a_bounded_number_of_open_files() {
        let dir = tempfile::tempdir().unwrap();
        let engine = HostEngine::new().unwrap();
        let bytes = wat::parse_str(GUEST).unwrap();
        let component = Component::from_binary(engine.engine(), &bytes).unwrap();
        let mut store = guest_store(engine.engine(), state(dir.path()));
        store.set_epoch_deadline(u64::MAX / 2);
        let instance = engine
            .linker()
            .instantiate_async(&mut store, &component)
            .await
            .unwrap();
        let fill = instance
            .get_typed_func::<(), ((u32, u32),)>(&mut store, "fill")
            .unwrap();
        let (got,) = fill.call_async(&mut store, ()).await.unwrap();
        // One place is the granted directory's.
        let insufficient_memory = 22;
        assert_eq!(got, (MAX_OPEN_FILES as u32 - 1, insufficient_memory));
    }

    #[tokio::test]
    async fn a_file_counts_until_nothing_keeps_it_open() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f"), "x").unwrap();
        let mut host = state(dir.path());
        let root = preopens::Host::get_directories(&mut host.ctx())
            .unwrap()
            .remove(0)
            .0
            .rep();
        let open = async |host: &mut HostState| {
            let root = Resource::new_borrow(root);
            let (path, read) = (PathFlags::empty(), DescriptorFlags::READ);
            let file = host.open_at(root, path, "f".into(), OpenFlags::empty(), read);
            file.await
        };
        let mut last = None;
        for _ in 1..MAX_OPEN_FILES {
            last = Some(open(&mut host).await.unwrap());
        }
        let last = last.unwrap();
        assert!(open(&mut host).await.is_err());

        // The stream keeps the file open.
        let borrowed = Resource::new_borrow(last.rep());
        let stream = host.read_via_stream(borrowed, 0).unwrap();
        HostDescriptor::drop(&mut host, last).unwrap();
        let err = open(&mut host).await.unwrap_err();
        assert!(matches!(
            err.downcast().unwrap(),
            ErrorCode::InsufficientMemory
        ));

        HostInputStream::drop(&mut host.table, stream)
            .await
            .unwrap();
        open(&mut host).await.unwrap();
        assert!(open(&mut host).await.is_err());
    }
}
