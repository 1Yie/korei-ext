//! Private workspaces with stable, lease-scoped root grants.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use anyhow::{bail, Context, Result};

use crate::snapshot_fs::{clone_into, regular, Dir};

static NEXT: AtomicU64 = AtomicU64::new(1);
const SNAPSHOT_SYNC_BATCH_FILES: usize = 64;
const SNAPSHOT_SYNC_WORKERS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotPreference {
    NativePreferred,
    PrivateCopy,
}

/// Preparation limit for the aggregate source roots.
///
/// The private baseline and working trees each represent this source, so
/// fallback full-copy bytes are bounded by twice this limit. Neither limit
/// enforces disk usage after execution starts.
#[derive(Debug, Clone, Copy)]
pub struct SnapshotBudget {
    /// Aggregate logical file bytes across all source roots.
    pub max_bytes: u64,
    pub max_entries: u64,
    pub max_depth: usize,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotStats {
    pub native_cow_files: u64,
    pub private_copy_files: u64,
    /// Logical bytes represented by the baseline and working trees.
    pub prepared_bytes: u64,
    pub prepared_entries: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RootId(usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotState {
    Prepared,
    Sealed,
    Published,
    RecoveryRequired,
    RolledBack,
}

/// Identity of one retained private root. Paths are host-owned records.
#[derive(Clone, Debug)]
pub struct RetainedRoot {
    pub source: PathBuf,
    pub source_identity: (u64, u64),
    pub baseline: PathBuf,
    pub baseline_identity: (u64, u64),
    pub working: PathBuf,
    pub working_identity: (u64, u64),
    pub source_mode: u32,
    pub original: Vec<RetainedEntry>,
}

#[derive(Clone, Debug)]
pub struct RetainedEntry {
    pub path: PathBuf,
    pub directory: bool,
    pub identity: (u64, u64),
    pub mode: u32,
}

/// Bytes of one sealed file change, read from pinned private roots. An absent
/// side denotes creation or deletion, never an I/O failure.
pub struct FileImages {
    pub before: Option<Vec<u8>>,
    pub after: Option<Vec<u8>>,
}

/// A private snapshot directory that survives the in-memory owner.
#[derive(Clone, Debug)]
pub struct RetainedSnapshot {
    pub container: PathBuf,
    pub container_identity: (u64, u64),
    pub budget: SnapshotBudget,
    pub preference: SnapshotPreference,
    pub stats: SnapshotStats,
    pub roots: Vec<RetainedRoot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    CreateFile,
    ModifyFile,
    DeleteFile,
    CreateDirectory,
    ModifyDirectory,
    DeleteDirectory,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotChange {
    pub root: RootId,
    pub path: PathBuf,
    pub kind: ChangeKind,
}

#[derive(Debug, Clone)]
pub struct PublishConflict {
    pub change: SnapshotChange,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct RecoveryRecord {
    pub root: RootId,
    pub target: PathBuf,
    /// A private, same-volume directory containing displaced originals and
    /// staged replacements. Retain this path in the host's durable audit.
    pub directory: PathBuf,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct PublishReport {
    pub applied: Vec<SnapshotChange>,
    pub conflicts: Vec<PublishConflict>,
    pub recovery_required: Vec<RecoveryRecord>,
    pub recovery_material: Vec<PathBuf>,
    pub cancelled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    directory: bool,
    identity: (u64, u64),
    mode: u32,
    size: u64,
}

struct Root {
    source: Dir,
    identity: (u64, u64),
    root_mode: u32,
    baseline: Dir,
    working: Dir,
    original: BTreeMap<PathBuf, Entry>,
}

#[derive(Default)]
struct RootBatch {
    values: Vec<Root>,
    next: OnceLock<Box<RootBatch>>,
}

impl RootBatch {
    fn iter(&self) -> impl Iterator<Item = &Root> {
        std::iter::successors(Some(self), |batch| batch.next.get().map(Box::as_ref))
            .flat_map(|batch| batch.values.iter())
    }

    fn len(&self) -> usize {
        self.iter().count()
    }

    fn get(&self, index: usize) -> Option<&Root> {
        self.iter().nth(index)
    }

    fn clear(&mut self) {
        self.values.clear();
        let mut next = self.next.take();
        while let Some(mut batch) = next {
            batch.values.clear();
            next = batch.next.take();
        }
    }
}

impl Drop for RootBatch {
    fn drop(&mut self) {
        self.clear();
    }
}

impl std::ops::Index<usize> for RootBatch {
    type Output = Root;

    fn index(&self, index: usize) -> &Self::Output {
        self.get(index).expect("snapshot root index out of bounds")
    }
}

struct Private {
    container: Option<Dir>,
    roots: RootBatch,
    active: AtomicUsize,
    owners: Mutex<Vec<Weak<crate::EffectiveOsGrants>>>,
    keep_container: AtomicBool,
}

impl Private {
    fn register_owner(&self, grants: &Arc<crate::EffectiveOsGrants>) {
        self.owners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Arc::downgrade(grants));
    }

    fn effective_grants(&self) -> Vec<Arc<crate::EffectiveOsGrants>> {
        let mut owners = self.owners.lock().unwrap_or_else(|e| e.into_inner());
        let live: Vec<_> = owners
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|grants| !grants.is_quiescent())
            .collect();
        owners.retain(|owner| owner.upgrade().is_some_and(|grants| !grants.is_quiescent()));
        live
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        // A retained container is reopened from its recorded identity. A
        // displaced container is also kept rather than following a replaced path.
        if self.keep_container.load(Ordering::Acquire) {
            return;
        }
        self.roots.clear();
        if let Some(container) = self.container.take() {
            if Dir::open(&container.path).and_then(|d| d.identity()).ok()
                == container.identity().ok()
            {
                let _ = remove_contents(&container);
                let path = container.path.clone();
                drop(container);
                if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
                    if let Ok(parent) = Dir::open(parent) {
                        let _ = parent.unlink(Path::new(name), true);
                    }
                }
            }
        }
    }
}

/// A host-minted capability. Keeping a lease alive prevents sealing.
pub struct SnapshotLease {
    private: Arc<Private>,
    root_count: usize,
    #[cfg(target_os = "macos")]
    pub(crate) storage_guard: Option<PathBuf>,
}

/// A file capability that keeps its snapshot unsealable until closed.
pub struct SnapshotFile {
    file: File,
    lease: SnapshotLease,
}

/// A pinned preimage and destination in a private workspace.
pub struct SnapshotWrite {
    lease: SnapshotLease,
    root: RootId,
    relative: PathBuf,
    ancestor: PathBuf,
    identity: (u64, u64),
    file: Option<File>,
    before: Option<Vec<u8>>,
}

impl SnapshotWrite {
    pub fn before(&self) -> Option<&[u8]> {
        self.before.as_deref()
    }

    pub fn verify(&self) -> Result<()> {
        let root = self.lease.dir(self.root)?;
        let ancestor = if self.ancestor.as_os_str().is_empty() {
            root.identity()?
        } else {
            root.child(&self.ancestor)?.identity()?
        };
        if ancestor != self.identity {
            bail!("staged parent directory changed");
        }
        let current = match root.read(&self.relative) {
            Ok(file) => Some(file),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        match (&self.file, current) {
            (None, None) => Ok(()),
            (Some(original), Some(mut current)) => {
                regular(original)?;
                if file_identity(original)? != file_identity(&current)? {
                    bail!("staged file identity changed");
                }
                let mut bytes = Vec::new();
                current.read_to_end(&mut bytes)?;
                if Some(bytes.as_slice()) != self.before() {
                    bail!("staged preimage changed");
                }
                Ok(())
            }
            _ => bail!("staged target changed"),
        }
    }

    /// Apply bytes, or delete with `None`, after checking the pinned preimage.
    pub fn apply(&self, content: Option<&[u8]>, auto_mkdir: bool) -> Result<()> {
        self.verify()?;
        let root = self.lease.dir(self.root)?;
        if auto_mkdir {
            if let Some(parent) = self.relative.parent() {
                let mut prefix = PathBuf::new();
                for component in parent.components() {
                    prefix.push(component);
                    match root.child(&prefix) {
                        Ok(_) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            root.mkdir(&prefix)?;
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
            }
        }
        match content {
            None => {
                self.verify()?;
                root.unlink(&self.relative, false)?;
            }
            Some(bytes) => {
                let mut file = match &self.file {
                    Some(original) => {
                        let file = root.write(&self.relative)?;
                        if file_identity(&file)? != file_identity(original)? {
                            bail!("staged file identity changed");
                        }
                        self.verify()?;
                        file
                    }
                    None => root.create(&self.relative)?,
                };
                regular(&file)?;
                file.set_len(0)?;
                file.write_all(bytes)?;
                file.sync_all()?;
            }
        }
        Ok(())
    }
}

impl SnapshotFile {
    pub fn try_clone(&self) -> std::io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
            lease: self.lease.retain(),
        })
    }

    pub fn metadata(&self) -> std::io::Result<std::fs::Metadata> {
        self.file.metadata()
    }

    pub fn sync_all(&self) -> std::io::Result<()> {
        self.file.sync_all()
    }
}

impl Read for SnapshotFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.file.read(buf)
    }
}

impl Write for SnapshotFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

impl Seek for SnapshotFile {
    fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
        self.file.seek(position)
    }
}

/// Empty private launch directory with no workspace read/write capability.
#[derive(Clone)]
pub struct WorkerScope {
    private: Arc<Private>,
    view: Option<Arc<SnapshotLease>>,
}

impl WorkerScope {
    /// All retained, non-quiescent owners of this shared private scope.
    pub fn effective_grants(&self) -> Vec<Arc<crate::EffectiveOsGrants>> {
        self.private.effective_grants()
    }

    pub fn prepare(storage_root: &Path) -> Result<Self> {
        let storage = Dir::open(storage_root)?;
        check_private(&storage)?;
        let container = storage.mkdir(Path::new(&unique("worker")))?;
        Ok(Self {
            private: Arc::new(Private {
                container: Some(container),
                roots: RootBatch::default(),
                active: AtomicUsize::new(0),
                owners: Mutex::new(Vec::new()),
                keep_container: AtomicBool::new(false),
            }),
            view: None,
        })
    }

    pub(crate) fn directory(&self) -> Result<&Path> {
        let dir = self
            .private
            .container
            .as_ref()
            .context("missing worker directory")?;
        if Dir::open(&dir.path)?.identity()? != dir.identity()? {
            bail!("private worker directory identity changed");
        }
        Ok(&dir.path)
    }

    pub(crate) fn register_owner(&self, grants: &Arc<crate::EffectiveOsGrants>) {
        self.private.register_owner(grants);
        if let Some(view) = &self.view {
            view.register_owner(grants);
        }
    }

    pub(crate) fn in_view(mut self, view: Arc<SnapshotLease>) -> Self {
        self.view = Some(view);
        self
    }

    pub(crate) fn admission_roots(&self) -> Result<Vec<PathBuf>> {
        self.view
            .as_ref()
            .map_or_else(|| Ok(Vec::new()), |view| view.admission_roots())
    }
}

impl Drop for SnapshotLease {
    fn drop(&mut self) {
        self.private.active.fetch_sub(1, Ordering::AcqRel);
    }
}

impl SnapshotLease {
    pub(crate) fn admission_roots(&self) -> Result<Vec<PathBuf>> {
        let mut paths = Vec::new();
        for root in self.private.roots.iter() {
            if Dir::open(&root.source.path)?.identity()? != root.identity
                || Dir::open(&root.working.path)?.identity()? != root.working.identity()?
            {
                bail!("snapshot root identity changed before owner admission");
            }
            paths.push(root.source.path.clone());
            paths.push(root.working.path.clone());
        }
        Ok(paths)
    }

    pub(crate) fn register_owner(&self, grants: &Arc<crate::EffectiveOsGrants>) {
        self.private.register_owner(grants);
    }

    fn dir(&self, root: RootId) -> Result<&Dir> {
        let working = &self.root(root)?.working;
        let container = self
            .private
            .container
            .as_ref()
            .context("snapshot container is unavailable")?;
        let relative = working
            .path
            .strip_prefix(&container.path)
            .context("working root left its snapshot container")?;
        let current = container.child(relative)?;
        if current.identity()? != working.identity()? {
            bail!("private execution root identity changed");
        }
        Ok(working)
    }

    /// Check a prepared execution root through its retained container handle.
    pub fn validate_root(&self, root: RootId) -> Result<()> {
        self.dir(root)?;
        Ok(())
    }

    /// Metadata obtained through the prepared root's no-follow handles.
    pub fn metadata(&self, root: RootId, relative: &Path) -> Result<std::fs::Metadata> {
        let dir = self.dir(root)?;
        if relative.as_os_str().is_empty() {
            return Ok(dir.metadata()?);
        }
        if dir.is_dir(relative)? {
            Ok(dir.child(relative)?.metadata()?)
        } else {
            Ok(dir.read(relative)?.metadata()?)
        }
    }

    /// Enumerate one directory through its pinned root.
    pub fn read_dir(&self, root: RootId, relative: &Path) -> Result<Vec<std::ffi::OsString>> {
        let dir = self.dir(root)?;
        if relative.as_os_str().is_empty() {
            Ok(dir.names()?)
        } else {
            Ok(dir.child(relative)?.names()?)
        }
    }

    /// Capture a write destination without changing its contents.
    pub fn stage_write(&self, root: RootId, relative: &Path) -> Result<SnapshotWrite> {
        crate::snapshot_fs::relative(relative)?;
        let dir = self.dir(root)?;
        let mut ancestor = relative.parent().unwrap_or(Path::new("")).to_path_buf();
        let identity = loop {
            if ancestor.as_os_str().is_empty() {
                break dir.identity()?;
            }
            match dir.child(&ancestor) {
                Ok(parent) => break parent.identity()?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    ancestor.pop();
                }
                Err(error) => return Err(error.into()),
            }
        };
        let (file, before) = match dir.read(relative) {
            Ok(mut file) => {
                let mut before = Vec::new();
                file.read_to_end(&mut before)?;
                (Some(file), Some(before))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (None, None),
            Err(error) => return Err(error.into()),
        };
        Ok(SnapshotWrite {
            lease: self.retain(),
            root,
            relative: relative.to_path_buf(),
            ancestor,
            identity,
            file,
            before,
        })
    }
    fn retain(&self) -> Self {
        self.private.active.fetch_add(1, Ordering::AcqRel);
        Self {
            private: Arc::clone(&self.private),
            root_count: self.root_count,
            #[cfg(target_os = "macos")]
            storage_guard: None,
        }
    }

    /// Mark one host storage deny for this launch only. Seatbelt must apply
    /// it before the grant for the leased copies, never before a source grant.
    #[cfg(target_os = "macos")]
    pub fn for_guarded_launch(&self, guard: &Path) -> Result<Self> {
        for id in self.roots() {
            let source = self.source_root(id)?;
            let working = self.working_root(id)?;
            if !guard.is_absolute()
                || !working.starts_with(guard)
                || working == guard
                || source.starts_with(guard)
                || guard.starts_with(source)
            {
                bail!("invalid private storage guard for snapshot lease");
            }
        }
        let mut launch = self.retain();
        launch.storage_guard = Some(guard.to_owned());
        Ok(launch)
    }

    pub fn roots(&self) -> impl Iterator<Item = RootId> + '_ {
        (0..self.root_count).map(RootId)
    }

    pub fn working_root(&self, root: RootId) -> Result<&Path> {
        Ok(&self.root(root)?.working.path)
    }

    pub fn source_root(&self, root: RootId) -> Result<&Path> {
        Ok(&self.root(root)?.source.path)
    }

    /// Maps a host absolute path to its linked private root and relative path.
    pub fn map_source(&self, path: &Path) -> Result<(RootId, PathBuf)> {
        for (id, root) in self.private.roots.iter().take(self.root_count).enumerate() {
            if let Ok(relative) = path.strip_prefix(&root.source.path) {
                if !relative.as_os_str().is_empty() {
                    crate::snapshot_fs::relative(relative)?;
                }
                return Ok((RootId(id), relative.to_owned()));
            }
        }
        bail!("path is outside the leased source roots")
    }

    pub fn read_file(&self, root: RootId, path: &Path) -> Result<SnapshotFile> {
        Ok(SnapshotFile {
            file: self.dir(root)?.read(path)?,
            lease: self.retain(),
        })
    }

    /// Read ignore configuration through current grants; missing paths and directories yield None.
    pub fn read_ignore_config<F>(&self, path: &Path, classify: F) -> Result<Option<Vec<u8>>>
    where
        F: FnMut(&Path) -> io::Result<Option<(RootId, PathBuf)>>,
    {
        self.read_ignore_config_view(path, classify, false)
    }

    /// Read prepared configuration from its immutable baseline.
    pub fn read_ignore_config_baseline<F>(
        &self,
        path: &Path,
        classify: F,
    ) -> Result<Option<Vec<u8>>>
    where
        F: FnMut(&Path) -> io::Result<Option<(RootId, PathBuf)>>,
    {
        self.read_ignore_config_view(path, classify, true)
    }

    fn read_ignore_config_view<F>(
        &self,
        path: &Path,
        mut classify: F,
        baseline: bool,
    ) -> Result<Option<Vec<u8>>>
    where
        F: FnMut(&Path) -> io::Result<Option<(RootId, PathBuf)>>,
    {
        if let Some(target) = classify(path)? {
            return self.read_prepared_ignore(path, target, &mut classify, baseline);
        }
        let (anchor, mut pending) = ignore_components(path)?;
        let mut directory = Dir::open(&anchor)?;
        let mut links = 0;
        loop {
            let remaining: PathBuf = pending.iter().collect();
            let coordinate = directory.path.join(&remaining);
            if let Some(target) = classify(&coordinate)? {
                return self.read_prepared_ignore(&coordinate, target, &mut classify, baseline);
            }
            if let Some(alias) = self.ignore_directory_alias(&directory)? {
                let path = alias.join(&remaining);
                let target =
                    classify(&path)?.context("prepared configuration alias lost its root")?;
                return self.read_prepared_ignore(&path, target, &mut classify, baseline);
            }
            let name = pending
                .pop_front()
                .context("configuration path is a directory")?;
            if name == ".." {
                directory = directory.config_parent()?;
                continue;
            }
            match directory.symlink_target(Path::new(&name)) {
                Ok(Some(target)) => {
                    links += 1;
                    if links > 40 {
                        bail!("too many configuration symlinks");
                    }
                    if target.has_root() {
                        let absolute = directory.path.join(&target);
                        let (anchor, mut components) = ignore_components(&absolute)?;
                        components.append(&mut pending);
                        pending = components;
                        directory = Dir::open(&anchor)?;
                    } else {
                        let mut components = ignore_relative_components(&target)?;
                        components.append(&mut pending);
                        pending = components;
                    }
                    continue;
                }
                Ok(None) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error.into()),
            }
            if !pending.is_empty() {
                directory = match directory.child(Path::new(&name)) {
                    Ok(directory) => directory,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                    Err(error) => return Err(error.into()),
                };
                continue;
            }
            if directory.is_dir(Path::new(&name))? {
                return Ok(None);
            }
            let mut file = match directory.read(Path::new(&name)) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            if let Some(alias) = self.ignore_directory_alias(&directory)? {
                let path = alias.join(&name);
                let target =
                    classify(&path)?.context("prepared configuration alias lost its root")?;
                return self.read_prepared_ignore(&path, target, &mut classify, baseline);
            }
            let identity = file_identity(&file)?;
            for root in self.private.roots.iter() {
                if let Some((relative, _)) = root
                    .original
                    .iter()
                    .find(|(_, entry)| !entry.directory && entry.identity == identity)
                {
                    let path = root.source.path.join(relative);
                    let target =
                        classify(&path)?.context("prepared configuration alias lost its root")?;
                    return self.read_prepared_ignore(&path, target, &mut classify, baseline);
                }
            }
            if let Some(target) = classify(&coordinate)? {
                return self.read_prepared_ignore(&coordinate, target, &mut classify, baseline);
            }
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            if self.ignore_directory_alias(&directory)?.is_some() {
                bail!("Host configuration directory entered a prepared root");
            }
            if classify(&coordinate)?.is_some() {
                bail!("Host configuration authorization changed");
            }
            return Ok(Some(bytes));
        }
    }

    fn read_prepared_ignore<F>(
        &self,
        path: &Path,
        (root, relative): (RootId, PathBuf),
        classify: &mut F,
        baseline: bool,
    ) -> Result<Option<Vec<u8>>>
    where
        F: FnMut(&Path) -> io::Result<Option<(RootId, PathBuf)>>,
    {
        let directory = if baseline {
            &self.root(root)?.baseline
        } else {
            self.dir(root)?
        };
        let file = match directory.is_dir(&relative) {
            Ok(true) => return Ok(None),
            Ok(false) => directory.read(&relative),
            Err(error) => Err(error),
        };
        let bytes = match file {
            Ok(mut file) => {
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)?;
                Some(bytes)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        if classify(path)? != Some((root, relative)) {
            bail!("prepared configuration authorization changed");
        }
        Ok(bytes)
    }

    fn ignore_directory_alias(&self, directory: &Dir) -> Result<Option<PathBuf>> {
        let identity = directory.identity()?;
        for root in self.private.roots.iter() {
            if identity == root.identity || identity == root.working.identity()? {
                return Ok(Some(root.source.path.clone()));
            }
            if let Some((relative, _)) = root
                .original
                .iter()
                .find(|(_, entry)| entry.directory && entry.identity == identity)
            {
                return Ok(Some(root.source.path.join(relative)));
            }
        }
        let lineage = directory.lineage()?;
        for root in self.private.roots.iter() {
            if lineage.contains(&root.identity) || lineage.contains(&root.working.identity()?) {
                bail!("Host configuration directory entered a prepared root");
            }
        }
        if let Some(container) = &self.private.container {
            if identity == container.identity()? || lineage.contains(&container.identity()?) {
                bail!("private snapshot storage is not Host configuration");
            }
        }
        Ok(None)
    }

    /// Creates a new regular file using O_EXCL/handle-relative traversal.
    pub fn create_file(&self, root: RootId, path: &Path) -> Result<SnapshotFile> {
        Ok(SnapshotFile {
            file: self.root(root)?.working.create(path)?,
            lease: self.retain(),
        })
    }

    /// Opens the inode before checking its type, then truncates that handle.
    pub fn write_file(&self, root: RootId, path: &Path, bytes: &[u8]) -> Result<()> {
        let mut file = self.root(root)?.working.write(path)?;
        file.set_len(0)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    }

    pub fn create_directory(&self, root: RootId, path: &Path) -> Result<()> {
        self.root(root)?.working.mkdir(path)?;
        Ok(())
    }

    fn root(&self, root: RootId) -> Result<&Root> {
        if root.0 >= self.root_count {
            bail!("root was not granted to this lease");
        }
        self.private
            .roots
            .get(root.0)
            .context("unknown snapshot root")
    }

    pub(crate) fn validate(&self) -> Result<()> {
        for root in self.private.roots.iter().take(self.root_count) {
            if Dir::open(&root.working.path)?.identity()? != root.working.identity()? {
                bail!("private execution root identity changed");
            }
        }
        Ok(())
    }
}

fn ignore_components(path: &Path) -> Result<(PathBuf, VecDeque<OsString>)> {
    if !path.is_absolute() {
        bail!("configuration path must be absolute");
    }
    let mut anchor = PathBuf::new();
    let mut pending = VecDeque::new();
    for part in path.components() {
        match part {
            Component::Prefix(_) | Component::RootDir => anchor.push(part.as_os_str()),
            Component::Normal(_) | Component::ParentDir => {
                pending.push_back(part.as_os_str().to_owned())
            }
            Component::CurDir => {}
        }
    }
    Ok((anchor, pending))
}

fn ignore_relative_components(path: &Path) -> Result<VecDeque<OsString>> {
    let mut pending = VecDeque::new();
    for part in path.components() {
        match part {
            Component::Normal(_) | Component::ParentDir => {
                pending.push_back(part.as_os_str().to_owned())
            }
            Component::CurDir => {}
            _ => bail!("unsupported drive-relative configuration symlink"),
        }
    }
    Ok(pending)
}

pub struct WorkspaceSnapshot {
    private: Arc<Private>,
    storage: Dir,
    state: SnapshotState,
    stats: SnapshotStats,
    budget: SnapshotBudget,
    preference: SnapshotPreference,
    changes: Vec<SnapshotChange>,
}

fn prepare_batch(
    sources: Vec<Dir>,
    container: Dir,
    first_index: usize,
    budget: SnapshotBudget,
    preference: SnapshotPreference,
    stats: &mut SnapshotStats,
    cancel: &AtomicBool,
) -> Result<Private> {
    let mut private = Private {
        container: Some(container),
        roots: RootBatch::default(),
        active: AtomicUsize::new(0),
        owners: Mutex::new(Vec::new()),
        keep_container: AtomicBool::new(false),
    };
    for (offset, source) in sources.into_iter().enumerate() {
        let index = first_index
            .checked_add(offset)
            .context("root index overflow")?;
        let container = private.container.as_ref().unwrap();
        let base = container.mkdir(Path::new(&format!("baseline-{index}")))?;
        let work = container.mkdir(Path::new(&format!("working-{index}")))?;
        stop_if_cancelled(cancel)?;
        let mut source_bytes = stats.prepared_bytes / 2;
        let mut original = inventory_until(&source, budget, cancel, &mut source_bytes)?;
        copy_tree(
            &source,
            &base,
            &mut original,
            budget,
            preference,
            stats,
            Some(&mut source_bytes),
            cancel,
        )?;
        stop_if_cancelled(cancel)?;
        let mut _working_bytes = 0;
        let mut working_inventory = inventory_until(&base, budget, cancel, &mut _working_bytes)?;
        copy_tree(
            &base,
            &work,
            &mut working_inventory,
            budget,
            preference,
            stats,
            None,
            cancel,
        )?;
        // The hook sits after the private copies so a test can move the live
        // tree the way an editor would during a long prepare.
        note_source_copied(&source);
        if !copied_tree_matches(&base, &original, budget)? {
            bail!("snapshot baseline does not match the committed inventory");
        }
        // The baseline is the immutable cut. Publication checks each changed
        // source path against it, so preparation need not reread every file.
        let identity = source.identity()?;
        let root_mode = mode(&source.metadata()?);
        private.roots.values.push(Root {
            source,
            identity,
            root_mode,
            baseline: base,
            working: work,
            original,
        });
    }
    private.container.as_ref().unwrap().sync()?;
    Ok(private)
}

impl WorkspaceSnapshot {
    pub fn prepare(
        source_roots: &[PathBuf],
        storage_root: &Path,
        budget: SnapshotBudget,
        preference: SnapshotPreference,
    ) -> Result<Self> {
        Self::prepare_cancellable(source_roots, storage_root, budget, preference, &KEEP_GOING)
    }

    /// Same as [`prepare`], but returns as soon as `cancel` is set. A file
    /// already being copied finishes; the rest of the tree is left unbuilt.
    pub fn prepare_cancellable(
        source_roots: &[PathBuf],
        storage_root: &Path,
        budget: SnapshotBudget,
        preference: SnapshotPreference,
        cancel: &AtomicBool,
    ) -> Result<Self> {
        if source_roots.is_empty() || budget.max_entries == 0 || budget.max_depth == 0 {
            bail!("snapshot requires roots and explicit nonzero entry/depth budgets");
        }
        let storage = Dir::open(storage_root).context("open private snapshot storage")?;
        check_private(&storage)?;
        let mut sources = Vec::new();
        for path in source_roots {
            let source = Dir::open(path).context("open source root without links")?;
            for previous in &sources {
                let previous: &Dir = previous;
                if roots_overlap(&source, previous)? {
                    bail!("source roots overlap");
                }
            }
            if roots_overlap(&source, &storage)? {
                bail!("source and snapshot storage overlap");
            }
            sources.push(source);
        }
        let name = unique("execution");
        let container = storage.mkdir(Path::new(&name))?;
        let mut stats = SnapshotStats::default();
        let private = prepare_batch(
            sources, container, 0, budget, preference, &mut stats, cancel,
        )?;
        Ok(Self {
            private: Arc::new(private),
            storage,
            state: SnapshotState::Prepared,
            stats,
            budget,
            preference,
            changes: Vec::new(),
        })
    }

    /// Append disjoint roots without widening existing leases.
    pub fn append_roots(&mut self, source_roots: &[PathBuf]) -> Result<Vec<RootId>> {
        self.append_roots_checked(source_roots, |_, _| Ok(()))
    }

    /// Check each pinned candidate pair before committing the entire root batch.
    /// The owners lock covers owner checks, the callback and batch commit.
    /// The callback must not reenter append or `effective_grants()`.
    pub fn append_roots_checked(
        &mut self,
        source_roots: &[PathBuf],
        mut check: impl FnMut(&Path, &Path) -> Result<()>,
    ) -> Result<Vec<RootId>> {
        if self.state != SnapshotState::Prepared || source_roots.is_empty() {
            bail!("appending roots requires a prepared snapshot and nonempty roots");
        }
        if Dir::open(&self.storage.path)?.identity()? != self.storage.identity()? {
            bail!("snapshot storage identity changed");
        }
        check_private(&self.storage)?;
        let container = self
            .private
            .container
            .as_ref()
            .context("missing snapshot container")?;
        if Dir::open(&container.path)?.identity()? != container.identity()? {
            bail!("snapshot container identity changed");
        }
        let mut sources = Vec::new();
        for path in source_roots {
            let source = Dir::open(path).context("open source root without links")?;
            for previous in self
                .private
                .roots
                .iter()
                .map(|root| &root.source)
                .chain(&sources)
            {
                if roots_overlap(&source, previous)? {
                    bail!("source roots overlap");
                }
            }
            if roots_overlap(&source, &self.storage)? {
                bail!("source and snapshot storage overlap");
            }
            sources.push(source);
        }
        let first = self.private.roots.len();
        let end = first
            .checked_add(sources.len())
            .context("root index overflow")?;
        let mut stats = self.stats;
        let mut prepared = prepare_batch(
            sources,
            container.mkdir(Path::new(&unique("roots")))?,
            first,
            self.budget,
            self.preference,
            &mut stats,
            &KEEP_GOING,
        )?;
        let owners = self
            .private
            .owners
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for root in prepared.roots.iter() {
            if Dir::open(&root.source.path)?.identity()? != root.identity
                || Dir::open(&root.working.path)?.identity()? != root.working.identity()?
            {
                bail!("candidate root identity changed before admission");
            }
            for owner in owners.iter().filter_map(Weak::upgrade) {
                if !owner.is_quiescent() {
                    owner.check_root_addition(&root.source.path, &root.working.path)?;
                }
            }
            check(&root.source.path, &root.working.path)?;
            if Dir::open(&root.source.path)?.identity()? != root.identity
                || Dir::open(&root.working.path)?.identity()? != root.working.identity()?
            {
                bail!("candidate root identity changed during admission");
            }
        }
        let mut tail = &self.private.roots;
        while let Some(next) = tail.next.get() {
            tail = next;
        }
        if let Err(batch) = tail.next.set(Box::new(std::mem::take(&mut prepared.roots))) {
            drop(batch);
            bail!("snapshot root admission changed");
        }
        drop(prepared.container.take());
        self.stats = stats;
        drop(owners);
        Ok((first..end).map(RootId).collect())
    }

    pub fn state(&self) -> SnapshotState {
        self.state
    }
    pub fn stats(&self) -> SnapshotStats {
        self.stats
    }

    /// All retained, non-quiescent owners, including failed startup owners.
    pub fn effective_grants(&self) -> Vec<Arc<crate::EffectiveOsGrants>> {
        self.private.effective_grants()
    }

    pub fn lease(&self) -> Result<SnapshotLease> {
        if self.state != SnapshotState::Prepared {
            bail!("snapshot is not accepting new work");
        }
        self.private.active.fetch_add(1, Ordering::AcqRel);
        Ok(SnapshotLease {
            private: Arc::clone(&self.private),
            root_count: self.private.roots.len(),
            #[cfg(target_os = "macos")]
            storage_guard: None,
        })
    }

    /// Return `None` while capability leases remain; validate and seal otherwise.
    /// The Host must stop admission before attempting publication.
    pub fn try_seal(&mut self) -> Result<Option<&[SnapshotChange]>> {
        if self.state != SnapshotState::Prepared {
            bail!("snapshot is not prepared");
        }
        if self.private.active.load(Ordering::Acquire) != 0 {
            return Ok(None);
        }
        self.seal().map(Some)
    }

    /// Host must first stop admission and quiesce all capability users. Active
    /// process guards and leases make an early seal fail closed.
    pub fn seal(&mut self) -> Result<&[SnapshotChange]> {
        if self.state != SnapshotState::Prepared {
            bail!("snapshot is not prepared");
        }
        if self.private.active.load(Ordering::Acquire) != 0 {
            bail!("snapshot still has active execution leases");
        }
        let mut changes = Vec::new();
        for (id, root) in self.private.roots.iter().enumerate() {
            if mode(&root.working.metadata()?) != mode(&root.baseline.metadata()?) {
                bail!("execution root permission changes are unsupported");
            }
            let working = inventory(&root.working, self.budget)?;
            let baseline = inventory(&root.baseline, self.budget)?;
            let paths: BTreeSet<_> = baseline.keys().chain(working.keys()).collect();
            for path in paths {
                let old = baseline.get(path);
                let new = working.get(path);
                if let (Some(old), Some(new)) = (old, new) {
                    if old.directory != new.directory {
                        bail!("file/directory type replacement requires separate executions");
                    }
                    if old.mode == new.mode
                        && (old.directory
                            || files_equal(&root.baseline.read(path)?, &root.working.read(path)?)?)
                    {
                        continue;
                    }
                }
                let kind = match (old, new) {
                    (None, Some(e)) if e.directory => ChangeKind::CreateDirectory,
                    (None, Some(_)) => ChangeKind::CreateFile,
                    (Some(e), None) if e.directory => ChangeKind::DeleteDirectory,
                    (Some(_), None) => ChangeKind::DeleteFile,
                    (Some(e), Some(_)) if e.directory => ChangeKind::ModifyDirectory,
                    (Some(_), Some(_)) => ChangeKind::ModifyFile,
                    _ => unreachable!(),
                };
                changes.push(SnapshotChange {
                    root: RootId(id),
                    path: path.clone(),
                    kind,
                });
            }
        }
        changes.sort_by_key(|c| {
            let depth = c.path.components().count();
            match c.kind {
                ChangeKind::CreateDirectory => (0, depth),
                ChangeKind::DeleteDirectory => (2, usize::MAX - depth),
                ChangeKind::ModifyDirectory => (3, usize::MAX - depth),
                _ => (1, depth),
            }
        });
        self.changes = changes;
        self.state = SnapshotState::Sealed;
        Ok(&self.changes)
    }

    pub fn diff(&self) -> Result<&[SnapshotChange]> {
        if self.state == SnapshotState::Prepared {
            bail!("seal before reading the diff");
        }
        Ok(&self.changes)
    }

    /// Read a file pair by sealed diff index for change tracking. Directory
    /// entries have no images. Each side is independently bounded; callers
    /// should keep only applied changes and never infer content from the
    /// original workspace, which can already have changed again.
    pub fn file_images(&self, index: usize, max_bytes: usize) -> Result<Option<FileImages>> {
        let change = self.diff()?.get(index).context("unknown snapshot change")?;
        let root = &self.private.roots[change.root.0];
        let read = |dir: &Dir| -> Result<Vec<u8>> {
            let mut bytes = Vec::new();
            dir.read(&change.path)?
                .take((max_bytes as u64).saturating_add(1))
                .read_to_end(&mut bytes)?;
            if bytes.len() > max_bytes {
                bail!("snapshot file exceeds tracking budget");
            }
            Ok(bytes)
        };
        use ChangeKind::*;
        let (before, after) = match change.kind {
            CreateFile => (None, Some(read(&root.working)?)),
            ModifyFile => (Some(read(&root.baseline)?), Some(read(&root.working)?)),
            DeleteFile => (Some(read(&root.baseline)?), None),
            _ => return Ok(None),
        };
        Ok(Some(FileImages { before, after }))
    }

    /// Cancellation is honored before the first host mutation. Once publishing
    /// starts the host receives every partial result and recovery location.
    pub fn publish(&mut self, cancelled: impl Fn() -> bool) -> Result<PublishReport> {
        if self.state != SnapshotState::Sealed {
            bail!("publish requires a sealed snapshot");
        }
        let mut report = PublishReport::default();
        if cancelled() {
            report.cancelled = true;
            return Ok(report);
        }
        for change in &self.changes {
            let root = &self.private.roots[change.root.0];
            if let Err(error) = preflight(root, change) {
                report.conflicts.push(PublishConflict {
                    change: change.clone(),
                    reason: error.to_string(),
                });
            }
        }
        // Preflight every path before making recovery directories or staging.
        if !report.conflicts.is_empty() {
            return Ok(report);
        }
        if cancelled() {
            report.cancelled = true;
            return Ok(report);
        }
        let mut created = BTreeMap::new();
        for change in &self.changes {
            if change.kind == ChangeKind::ModifyDirectory {
                continue;
            }
            let root = &self.private.roots[change.root.0];
            if let Err(error) = publish_one(root, change, &mut report, &created) {
                report.conflicts.push(PublishConflict {
                    change: change.clone(),
                    reason: error.to_string(),
                });
                break;
            }
            if change.kind == ChangeKind::CreateDirectory {
                match root.source.child(&change.path).and_then(|dir| {
                    Ok(Entry {
                        directory: true,
                        identity: dir.identity()?,
                        mode: mode(&dir.metadata()?),
                        size: 0,
                    })
                }) {
                    Ok(entry) => {
                        created.insert((change.root, change.path.clone()), entry);
                    }
                    Err(error) => {
                        report.conflicts.push(PublishConflict {
                            change: change.clone(),
                            reason: error.to_string(),
                        });
                        break;
                    }
                }
            }
            if !report.recovery_required.is_empty() {
                break;
            }
        }
        if report.conflicts.is_empty() && report.recovery_required.is_empty() {
            let mut directories: Vec<_> = self
                .changes
                .iter()
                .filter(|change| {
                    matches!(
                        change.kind,
                        ChangeKind::CreateDirectory | ChangeKind::ModifyDirectory
                    )
                })
                .collect();
            directories.sort_by_key(|change| std::cmp::Reverse(change.path.components().count()));
            for change in directories {
                let root = &self.private.roots[change.root.0];
                let result = if change.kind == ChangeKind::ModifyDirectory {
                    publish_one(root, change, &mut report, &created)
                } else {
                    (|| -> Result<()> {
                        let (parent, name) = checked_parent(root, change, &created)?;
                        let directory = parent.child(Path::new(&name))?;
                        let expected = &created[&(change.root, change.path.clone())];
                        if directory.identity()? != expected.identity
                            || mode(&directory.metadata()?) != expected.mode
                        {
                            bail!("created directory identity or permissions changed");
                        }
                        directory.set_permissions(
                            root.working.child(&change.path)?.metadata()?.permissions(),
                        )?;
                        directory.sync()?;
                        Ok(())
                    })()
                };
                if let Err(error) = result {
                    report.conflicts.push(PublishConflict {
                        change: change.clone(),
                        reason: error.to_string(),
                    });
                    break;
                }
            }
        }
        if !report.applied.is_empty()
            && !report.conflicts.is_empty()
            && report.recovery_required.is_empty()
        {
            let completed_files = report.applied.iter().filter(|change| {
                !matches!(
                    change.kind,
                    ChangeKind::CreateDirectory | ChangeKind::DeleteDirectory
                )
            });
            for (change, directory) in completed_files.zip(&report.recovery_material) {
                report.recovery_required.push(RecoveryRecord {
                    root: change.root,
                    target: self.private.roots[change.root.0]
                        .source
                        .path
                        .join(&change.path),
                    directory: directory.clone(),
                    reason: "partial publication requires host reconciliation of applied changes"
                        .into(),
                });
            }
            if report.recovery_required.is_empty() {
                let change = &report.applied[0];
                let source = &self.private.roots[change.root.0].source.path;
                report.recovery_required.push(RecoveryRecord {
                    root: change.root,
                    target: source.join(&change.path),
                    directory: source.clone(),
                    reason: "partial directory publication requires host reconciliation".into(),
                });
            }
        }
        self.state = if !report.recovery_required.is_empty() {
            SnapshotState::RecoveryRequired
        } else if report.conflicts.is_empty() {
            SnapshotState::Published
        } else {
            SnapshotState::Sealed
        };
        Ok(report)
    }

    /// Discards only the private execution state. Published host effects and
    /// same-volume recovery material remain owned by the host.
    pub fn rollback(mut self) -> Result<()> {
        if self.private.active.load(Ordering::Acquire) != 0 {
            bail!("cannot discard an active snapshot");
        }
        self.state = SnapshotState::RolledBack;
        Ok(())
    }

    /// Keep the private directory after this snapshot is dropped.
    ///
    /// Active leases fail closed and the directory is still kept. A changed
    /// identity is not retained and is not deleted.
    pub fn retain_private(&self) -> Result<RetainedSnapshot> {
        let container = self
            .private
            .container
            .as_ref()
            .context("missing snapshot container")?;
        if Dir::open(&container.path)?.identity()? != container.identity()? {
            bail!("snapshot container identity changed");
        }
        if self.private.active.load(Ordering::Acquire) != 0 {
            self.private.keep_container.store(true, Ordering::Release);
            bail!("cannot record a snapshot that still has active execution leases");
        }
        let mut roots = Vec::new();
        for root in self.private.roots.iter() {
            if Dir::open(&root.source.path)?.identity()? != root.identity
                || Dir::open(&root.baseline.path)?.identity()? != root.baseline.identity()?
                || Dir::open(&root.working.path)?.identity()? != root.working.identity()?
            {
                bail!("snapshot root identity changed before retain");
            }
            roots.push(RetainedRoot {
                source: root.source.path.clone(),
                source_identity: root.identity,
                baseline: root.baseline.path.clone(),
                baseline_identity: root.baseline.identity()?,
                working: root.working.path.clone(),
                working_identity: root.working.identity()?,
                source_mode: root.root_mode,
                original: root
                    .original
                    .iter()
                    .map(|(path, entry)| RetainedEntry {
                        path: path.clone(),
                        directory: entry.directory,
                        identity: entry.identity,
                        mode: entry.mode,
                    })
                    .collect(),
            });
        }
        self.private.keep_container.store(true, Ordering::Release);
        Ok(RetainedSnapshot {
            container: container.path.clone(),
            container_identity: container.identity()?,
            budget: self.budget,
            preference: self.preference,
            stats: self.stats,
            roots,
        })
    }

    /// Reopen a retained private directory after its identity still matches.
    pub fn reopen(record: &RetainedSnapshot) -> Result<Self> {
        let container = Dir::open(&record.container).context("open retained snapshot")?;
        if container.identity()? != record.container_identity {
            bail!("retained snapshot identity changed");
        }
        let storage = Dir::open(
            record
                .container
                .parent()
                .context("retained snapshot has no storage parent")?,
        )?;
        check_private(&storage)?;
        let mut private = Private {
            container: Some(container),
            roots: RootBatch::default(),
            active: AtomicUsize::new(0),
            owners: Mutex::new(Vec::new()),
            keep_container: AtomicBool::new(true),
        };
        for (index, retained) in record.roots.iter().enumerate() {
            let source = Dir::open(&retained.source).context("open retained source root")?;
            let baseline = Dir::open(&retained.baseline).context("open retained baseline root")?;
            let working = Dir::open(&retained.working).context("open retained working root")?;
            if source.identity()? != retained.source_identity
                || baseline.identity()? != retained.baseline_identity
                || working.identity()? != retained.working_identity
            {
                bail!("retained root identity changed");
            }
            if index != private.roots.len() {
                bail!("retained roots are not contiguous");
            }
            let mut original = BTreeMap::new();
            if retained.original.len() as u64 > record.budget.max_entries {
                bail!("retained inventory exceeds its entry budget");
            }
            for entry in &retained.original {
                if entry.path.as_os_str().is_empty()
                    || entry
                        .path
                        .components()
                        .any(|part| !matches!(part, std::path::Component::Normal(_)))
                    || entry.path.components().count() > record.budget.max_depth
                {
                    bail!("invalid retained inventory path");
                }
                if original
                    .insert(
                        entry.path.clone(),
                        Entry {
                            directory: entry.directory,
                            identity: entry.identity,
                            mode: entry.mode,
                            size: 0,
                        },
                    )
                    .is_some()
                {
                    bail!("duplicate retained inventory path");
                }
            }
            if !copied_tree_matches(&baseline, &original, record.budget)? {
                bail!("retained baseline does not match its original inventory");
            }
            private.roots.values.push(Root {
                identity: retained.source_identity,
                root_mode: retained.source_mode,
                original,
                source,
                baseline,
                working,
            });
        }
        Ok(Self {
            private: Arc::new(private),
            storage,
            state: SnapshotState::Prepared,
            stats: record.stats,
            budget: record.budget,
            preference: record.preference,
            changes: Vec::new(),
        })
    }

    /// Delete a retained directory only when its identity still matches.
    pub fn discard_retained(record: &RetainedSnapshot) -> Result<()> {
        let container = Dir::open(&record.container).context("open retained snapshot")?;
        if container.identity()? != record.container_identity {
            bail!("retained snapshot identity changed; refusing to delete it");
        }
        remove_contents(&container)?;
        let path = container.path.clone();
        drop(container);
        let parent = Dir::open(path.parent().context("retained snapshot has no parent")?)?;
        parent.unlink(
            Path::new(path.file_name().context("retained snapshot has no name")?),
            true,
        )?;
        Ok(())
    }
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}
fn roots_overlap(a: &Dir, b: &Dir) -> Result<bool> {
    Ok(overlaps(&a.path, &b.path)
        || a.lineage()?.contains(&b.identity()?)
        || b.lineage()?.contains(&a.identity()?))
}
fn unique(prefix: &str) -> String {
    format!(
        ".korei-{prefix}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

fn skipped_inventory_dir(name: &OsString) -> bool {
    matches!(
        name.as_os_str().to_str(),
        Some("target" | "node_modules" | ".scratch")
    )
}

static KEEP_GOING: AtomicBool = AtomicBool::new(false);

fn stop_if_cancelled(cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        bail!("snapshot preparation cancelled");
    }
    Ok(())
}

fn inventory(root: &Dir, budget: SnapshotBudget) -> Result<BTreeMap<PathBuf, Entry>> {
    let mut source_bytes = 0;
    inventory_until(root, budget, &KEEP_GOING, &mut source_bytes)
}

fn inventory_until(
    root: &Dir,
    budget: SnapshotBudget,
    cancel: &AtomicBool,
    source_bytes: &mut u64,
) -> Result<BTreeMap<PathBuf, Entry>> {
    fn visit(
        dir: &Dir,
        prefix: &Path,
        map: &mut BTreeMap<PathBuf, Entry>,
        budget: SnapshotBudget,
        source_bytes: &mut u64,
        cancel: &AtomicBool,
    ) -> Result<()> {
        stop_if_cancelled(cancel)?;
        for name in dir.names()? {
            let directory = match dir.inventory_kind(Path::new(&name))? {
                Some(directory) => directory,
                None => continue,
            };
            if directory && skipped_inventory_dir(&name) {
                continue;
            }
            let path = prefix.join(&name);
            if path.components().count() > budget.max_depth
                || map.len() as u64 >= budget.max_entries
            {
                bail!("snapshot entry/depth budget exceeded");
            }
            let (identity, mode, size) = if directory {
                let child = dir.child(Path::new(&name))?;
                let identity = child.identity()?;
                let mode = mode(&child.metadata()?);
                map.insert(
                    path.clone(),
                    Entry {
                        directory,
                        identity,
                        mode,
                        size: 0,
                    },
                );
                visit(&child, &path, map, budget, source_bytes, cancel)?;
                continue;
            } else {
                let file = dir.read(Path::new(&name))?;
                let metadata = file.metadata()?;
                *source_bytes = source_bytes
                    .checked_add(metadata.len())
                    .context("snapshot byte count overflow")?;
                if *source_bytes > budget.max_bytes {
                    bail!("snapshot source byte budget exceeded");
                }
                (file_identity(&file)?, mode(&metadata), metadata.len())
            };
            map.insert(
                path,
                Entry {
                    directory,
                    identity,
                    mode,
                    size,
                },
            );
        }
        Ok(())
    }
    let mut entries = BTreeMap::new();
    visit(
        root,
        Path::new(""),
        &mut entries,
        budget,
        source_bytes,
        cancel,
    )?;
    if entries
        .values()
        .any(|entry| entry.identity.0 != root.identity().map(|id| id.0).unwrap_or(u64::MAX))
    {
        bail!("cross-device source trees are forbidden");
    }
    Ok(entries)
}

fn copy_tree(
    source: &Dir,
    target: &Dir,
    entries: &mut BTreeMap<PathBuf, Entry>,
    budget: SnapshotBudget,
    preference: SnapshotPreference,
    stats: &mut SnapshotStats,
    mut source_bytes: Option<&mut u64>,
    cancel: &AtomicBool,
) -> Result<()> {
    let paths: Vec<PathBuf> = entries.keys().cloned().collect();
    let mut pending_sync = Vec::with_capacity(SNAPSHOT_SYNC_BATCH_FILES);
    for path in paths {
        stop_if_cancelled(cancel)?;
        let entry = entries.get_mut(&path).context("snapshot entry missing")?;
        stats.prepared_entries = stats
            .prepared_entries
            .checked_add(1)
            .context("entry overflow")?;
        if stats.prepared_entries > budget.max_entries {
            bail!("snapshot preparation entry budget exceeded");
        }
        if entry.directory {
            target.mkdir(&path)?;
            continue;
        }
        let mut attempts = 0;
        loop {
            match copy_file(source, target, &path, entry, preference, stats) {
                Ok((native, output)) => {
                    if native {
                        stats.native_cow_files += 1;
                    } else {
                        stats.private_copy_files += 1;
                    }
                    pending_sync.push(output);
                    if pending_sync.len() == SNAPSHOT_SYNC_BATCH_FILES {
                        sync_snapshot_files(&pending_sync)?;
                        pending_sync.clear();
                    }
                    break;
                }
                Err(error) if attempts < 2 && source_churn(&error) => {
                    attempts += 1;
                    let _ = target.unlink(&path, false);
                    let old_size = entry.size;
                    refresh_file_entry(source, &path, entry)?;
                    if let Some(source_bytes) = source_bytes.as_deref_mut() {
                        let next_source_bytes = source_bytes
                            .checked_sub(old_size)
                            .and_then(|bytes| bytes.checked_add(entry.size))
                            .context("snapshot source byte count overflow")?;
                        if next_source_bytes > budget.max_bytes {
                            bail!("snapshot source byte budget exceeded");
                        }
                        *source_bytes = next_source_bytes;
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
    sync_snapshot_files(&pending_sync)?;
    for (path, entry) in entries.iter().rev() {
        if entry.directory {
            target
                .child(path)?
                .set_permissions(source.child(path)?.metadata()?.permissions())?;
        }
    }
    target.sync()?;
    Ok(())
}

fn sync_snapshot_files(files: &[File]) -> Result<()> {
    if files.is_empty() {
        return Ok(());
    }
    let worker_count = files.len().min(SNAPSHOT_SYNC_WORKERS);
    if worker_count == 1 {
        return files[0].sync_all().context("sync snapshot file");
    }
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..worker_count)
            .map(|worker| {
                scope.spawn(move || {
                    for index in (worker..files.len()).step_by(worker_count) {
                        files[index].sync_all()?;
                    }
                    Ok::<_, std::io::Error>(())
                })
            })
            .collect();
        let mut first_error = None;
        let mut worker_panicked = false;
        for worker in workers {
            match worker.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) if first_error.is_none() => first_error = Some(error),
                Ok(Err(_)) => {}
                Err(_) => worker_panicked = true,
            }
        }
        if worker_panicked {
            bail!("snapshot file sync worker panicked");
        }
        if let Some(error) = first_error {
            return Err(error).context("sync snapshot file");
        }
        Ok(())
    })
}

fn copy_file(
    source: &Dir,
    target: &Dir,
    path: &Path,
    entry: &Entry,
    preference: SnapshotPreference,
    stats: &mut SnapshotStats,
) -> Result<(bool, File)> {
    let input = source.read(path)?;
    let before = input.metadata()?;
    if file_identity(&input)? != entry.identity {
        bail!("source file identity changed");
    }
    if before.len() != entry.size {
        bail!("source length changed during copy");
    }
    let next_bytes = stats
        .prepared_bytes
        .checked_add(before.len())
        .context("byte overflow")?;
    let (output, native) = clone_into(
        &input,
        target,
        path,
        preference == SnapshotPreference::NativePreferred,
    )?;
    set_mode(&output, entry.mode)?;
    if output.metadata()?.len() != before.len()
        || before.len() != input.metadata()?.len()
        || (!native && !files_equal(&input, &output)?)
    {
        bail!("source changed during copy");
    }
    stats.prepared_bytes = next_bytes;
    Ok((native, output))
}

fn refresh_file_entry(source: &Dir, path: &Path, entry: &mut Entry) -> Result<()> {
    let file = source.read(path)?;
    let metadata = file.metadata()?;
    entry.identity = file_identity(&file)?;
    entry.mode = mode(&metadata);
    entry.size = metadata.len();
    Ok(())
}

fn source_churn(error: &anyhow::Error) -> bool {
    let text = format!("{error:#}");
    text.contains("source file identity changed")
        || text.contains("source changed during copy")
        || text.contains("source length changed during copy")
}

/// The private baseline matches the inventory that was copied. Identities differ
/// because the copies are new files; path, kind and mode are the cut.
fn copied_tree_matches(
    baseline: &Dir,
    original: &BTreeMap<PathBuf, Entry>,
    budget: SnapshotBudget,
) -> Result<bool> {
    let copied = inventory(baseline, budget)?;
    if copied.len() != original.len() {
        return Ok(false);
    }
    for (path, entry) in original {
        match copied.get(path) {
            Some(got) if got.directory == entry.directory && got.mode == entry.mode => {}
            _ => return Ok(false),
        }
    }
    Ok(true)
}

#[cfg(test)]
thread_local! {
    static AFTER_SOURCE_COPY: std::cell::Cell<Option<fn(&Path)>> = const { std::cell::Cell::new(None) };
}

fn note_source_copied(source: &Dir) {
    #[cfg(test)]
    AFTER_SOURCE_COPY.with(|slot| {
        if let Some(hook) = slot.take() {
            hook(&source.path);
        }
    });
    let _ = source;
}

fn files_equal(a: &File, b: &File) -> Result<bool> {
    if a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    let mut a = a.try_clone()?;
    let mut b = b.try_clone()?;
    a.seek(SeekFrom::Start(0))?;
    b.seek(SeekFrom::Start(0))?;
    let mut x = [0; 65536];
    let mut y = [0; 65536];
    loop {
        let nx = a.read(&mut x)?;
        let ny = b.read(&mut y)?;
        if nx != ny || x[..nx] != y[..ny] {
            return Ok(false);
        }
        if nx == 0 {
            return Ok(true);
        }
    }
}

fn preflight(root: &Root, change: &SnapshotChange) -> Result<()> {
    let current_root = Dir::open(&root.source.path)?;
    if current_root.identity()? != root.identity
        || mode(&current_root.metadata()?) != root.root_mode
    {
        bail!("source root identity or permissions changed");
    }
    let mut parent = change.path.parent();
    while let Some(path) = parent.filter(|p| !p.as_os_str().is_empty()) {
        if let Some(entry) = root.original.get(path) {
            let current = root.source.child(path)?;
            if current.identity()? != entry.identity || mode(&current.metadata()?) != entry.mode {
                bail!("source parent identity or permissions changed");
            }
        }
        parent = path.parent();
    }
    match root.original.get(&change.path) {
        Some(entry) => {
            if root.source.is_dir(&change.path)? != entry.directory {
                bail!("target type changed");
            }
            if entry.directory {
                let directory = root.source.child(&change.path)?;
                if directory.identity()? != entry.identity
                    || mode(&directory.metadata()?) != entry.mode
                {
                    bail!("target directory identity or permissions changed");
                }
            } else {
                let file = root.source.read(&change.path)?;
                if file_identity(&file)? != entry.identity
                    || mode(&file.metadata()?) != entry.mode
                    || !files_equal(&file, &root.baseline.read(&change.path)?)?
                {
                    bail!("target content, permissions or identity changed");
                }
            }
        }
        None => match root.source.is_dir(&change.path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => bail!("new target already exists or is unsafe"),
        },
    }
    Ok(())
}

fn publish_one(
    root: &Root,
    change: &SnapshotChange,
    report: &mut PublishReport,
    created: &BTreeMap<(RootId, PathBuf), Entry>,
) -> Result<()> {
    preflight(root, change)?;
    let (parent, name) = checked_parent(root, change, created)?;
    if change.kind == ChangeKind::CreateDirectory {
        parent.mkdir(Path::new(&name))?;
        report.applied.push(change.clone());
        parent.sync()?;
        return Ok(());
    }
    if change.kind == ChangeKind::DeleteDirectory {
        // rmdir refuses to discard concurrent additions.
        parent.unlink(Path::new(&name), true)?;
        report.applied.push(change.clone());
        return Ok(());
    }
    let recovery = parent.mkdir(Path::new(&unique("publish")))?;
    report.recovery_material.push(recovery.path.clone());
    if change.kind == ChangeKind::ModifyDirectory {
        let original = recovery.mkdir(Path::new("original"))?;
        original.set_permissions(root.baseline.child(&change.path)?.metadata()?.permissions())?;
        original.sync()?;
        recovery.sync()?;
        parent.sync()?;
        preflight(root, change)?;
        let directory = parent.child(Path::new(&name))?;
        directory.set_permissions(root.working.child(&change.path)?.metadata()?.permissions())?;
        report.applied.push(change.clone());
        directory.sync()?;
        return Ok(());
    }
    let stage = Path::new("replacement");
    if change.kind != ChangeKind::DeleteFile {
        let input = root.working.read(&change.path)?;
        let (output, _) = clone_into(&input, &recovery, stage, true)?;
        set_mode(&output, mode(&input.metadata()?))?;
        output.sync_all()?;
        recovery.sync()?;
    }
    if change.kind != ChangeKind::CreateFile {
        // NOREPLACE prevents overwriting an existing recovery object.
        // Moving the original is the first destructive publish operation.
        preflight(root, change)?;
        report.recovery_required.push(RecoveryRecord {
            root: change.root,
            target: root.source.path.join(&change.path),
            directory: recovery.path.clone(),
            reason: "publish interrupted after preparing recovery material".into(),
        });
        parent.rename_new(Path::new(&name), &recovery, Path::new("original"))?;
        recovery.sync()?;
        parent.sync()?;
        let displaced = recovery.read(Path::new("original"))?;
        let original = &root.original[&change.path];
        if file_identity(&displaced)? != original.identity
            || mode(&displaced.metadata()?) != original.mode
            || !files_equal(&displaced, &root.baseline.read(&change.path)?)?
        {
            let reason = "target changed during publish; displaced data retained";
            if recovery
                .rename_new(Path::new("original"), &parent, Path::new(&name))
                .is_ok()
            {
                recovery.sync()?;
                parent.sync()?;
                report.recovery_required.pop();
            }
            bail!("{reason}");
        }
    }
    if change.kind == ChangeKind::CreateFile {
        report.recovery_required.push(RecoveryRecord {
            root: change.root,
            target: root.source.path.join(&change.path),
            directory: recovery.path.clone(),
            reason: "publish interrupted while installing a new file".into(),
        });
    }
    if change.kind != ChangeKind::DeleteFile {
        if let Err(error) = recovery.rename_new(stage, &parent, Path::new(&name)) {
            // Restore only into a vacant name; never overwrite a user change.
            if change.kind == ChangeKind::ModifyFile
                && recovery
                    .rename_new(Path::new("original"), &parent, Path::new(&name))
                    .is_ok()
            {
                recovery.sync()?;
                parent.sync()?;
                report.recovery_required.pop();
            }
            return Err(error.into());
        }
    }
    recovery.sync()?;
    parent.sync()?;
    report.recovery_required.pop();
    report.applied.push(change.clone());
    Ok(())
}

fn checked_parent(
    root: &Root,
    change: &SnapshotChange,
    created: &BTreeMap<(RootId, PathBuf), Entry>,
) -> Result<(Dir, std::ffi::OsString)> {
    let mut dir = Dir::open(&root.source.path)?;
    if dir.identity()? != root.identity || mode(&dir.metadata()?) != root.root_mode {
        bail!("source root identity or permissions changed");
    }
    let mut prefix = PathBuf::new();
    let mut components = change.path.components().peekable();
    while let Some(component) = components.next() {
        let name = component.as_os_str();
        if components.peek().is_none() {
            return Ok((dir, name.to_owned()));
        }
        prefix.push(name);
        dir = dir.child(Path::new(name))?;
        let expected = root
            .original
            .get(&prefix)
            .or_else(|| created.get(&(change.root, prefix.clone())))
            .context("unrecognized publish parent")?;
        if dir.identity()? != expected.identity || mode(&dir.metadata()?) != expected.mode {
            bail!("publish parent identity or permissions changed");
        }
    }
    bail!("empty publish path")
}

fn remove_contents(dir: &Dir) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        dir.set_permissions(std::fs::Permissions::from_mode(0o700))?;
    }
    for name in dir.names()? {
        let path = Path::new(&name);
        if let Ok(child) = dir.child(path) {
            remove_contents(&child)?;
            drop(child);
            dir.unlink(path, true)?;
        } else {
            dir.unlink(path, false)?;
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod ignore_config_tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn host_config_link_resolution_uses_physical_parent_components() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let source = base.join("source");
        let storage = base.join("storage");
        let host = base.join("host");
        let actual = base.join("actual");
        for path in [&source, &storage, &host, &actual] {
            std::fs::create_dir(path).unwrap();
        }
        std::fs::set_permissions(&storage, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir(actual.join("child")).unwrap();
        std::fs::write(actual.join("config"), b"physical-parent").unwrap();
        std::fs::write(host.join("config"), b"lexical-parent").unwrap();
        symlink(actual.join("child"), host.join("dir")).unwrap();
        symlink("dir/../config", host.join("link")).unwrap();
        let snapshot = WorkspaceSnapshot::prepare(
            &[source],
            &storage,
            SnapshotBudget {
                max_bytes: 1024,
                max_entries: 32,
                max_depth: 8,
            },
            SnapshotPreference::PrivateCopy,
        )
        .unwrap();
        let lease = snapshot.lease().unwrap();
        assert_eq!(
            lease
                .read_ignore_config(&host.join("link"), |_| Ok(None))
                .unwrap()
                .unwrap(),
            b"physical-parent"
        );
        symlink("cycle", host.join("cycle")).unwrap();
        assert!(lease
            .read_ignore_config(&host.join("cycle"), |_| Ok(None))
            .is_err());
        assert!(lease
            .read_ignore_config(&host.join("missing/config"), |_| Ok(None))
            .unwrap()
            .is_none());
    }

    #[test]
    fn host_config_link_resolution_rejects_replacement_after_probe() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        std::fs::write(base.join("config"), b"first").unwrap();
        std::fs::write(base.join("outside"), b"second").unwrap();
        let directory = Dir::open(&base).unwrap();
        assert!(directory
            .symlink_target(Path::new("config"))
            .unwrap()
            .is_none());
        std::fs::rename(base.join("config"), base.join("saved")).unwrap();
        symlink("outside", base.join("config")).unwrap();
        assert!(directory.read(Path::new("config")).is_err());
        std::fs::create_dir(base.join("child")).unwrap();
        assert!(directory
            .symlink_target(Path::new("child"))
            .unwrap()
            .is_none());
        std::fs::rename(base.join("child"), base.join("saved-child")).unwrap();
        symlink(&base, base.join("child")).unwrap();
        assert!(directory.child(Path::new("child")).is_err());
    }

    #[test]
    fn inventory_skips_links_without_failing_preparation() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let source = base.join("source");
        let storage = base.join("storage");
        let outside = base.join("outside");
        std::fs::create_dir(&source).unwrap();
        std::fs::create_dir(&storage).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::set_permissions(&storage, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(source.join("keep.txt"), b"kept").unwrap();
        std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
        symlink(outside.join("secret.txt"), source.join("link")).unwrap();
        std::fs::write(source.join("linked.txt"), b"hard").unwrap();
        std::fs::hard_link(source.join("linked.txt"), source.join("hard")).unwrap();
        let snapshot = WorkspaceSnapshot::prepare(
            &[source],
            &storage,
            SnapshotBudget {
                max_bytes: 4096,
                max_entries: 32,
                max_depth: 4,
            },
            SnapshotPreference::PrivateCopy,
        )
        .unwrap();
        let working = &snapshot.private.roots.values[0].working.path;
        assert_eq!(std::fs::read(working.join("keep.txt")).unwrap(), b"kept");
        assert!(!working.join("link").exists());
        assert!(!working.join("linked.txt").exists());
        assert!(!working.join("hard").exists());
        assert!(snapshot.private.roots.values[0]
            .source
            .is_dir(Path::new("link"))
            .is_err());
    }

    #[test]
    fn inventory_skips_generated_directories() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let source = base.join("source");
        let storage = base.join("storage");
        std::fs::create_dir(&source).unwrap();
        std::fs::create_dir(&storage).unwrap();
        std::fs::set_permissions(&storage, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(source.join("keep.txt"), b"kept").unwrap();
        std::fs::create_dir(source.join(".husk")).unwrap();
        std::fs::write(source.join(".husk/config.toml"), b"kept").unwrap();
        let generated = source.join("target");
        std::fs::create_dir(&generated).unwrap();
        std::fs::write(generated.join("huge.bin"), vec![1; 64]).unwrap();
        let snapshot = WorkspaceSnapshot::prepare(
            &[source],
            &storage,
            SnapshotBudget {
                max_bytes: 32,
                max_entries: 32,
                max_depth: 4,
            },
            SnapshotPreference::PrivateCopy,
        )
        .unwrap();
        let working = &snapshot.private.roots.values[0].working.path;
        assert_eq!(std::fs::read(working.join("keep.txt")).unwrap(), b"kept");
        assert_eq!(
            std::fs::read(working.join(".husk/config.toml")).unwrap(),
            b"kept"
        );
        assert!(!working.join("target").exists());
    }

    #[test]
    fn prepare_stops_when_cancel_is_already_set() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let source = base.join("source");
        let storage = base.join("storage");
        std::fs::create_dir(&source).unwrap();
        std::fs::create_dir(&storage).unwrap();
        std::fs::set_permissions(&storage, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(source.join("keep.txt"), b"v1").unwrap();
        let cancel = std::sync::atomic::AtomicBool::new(true);
        let error = match WorkspaceSnapshot::prepare_cancellable(
            &[source],
            &storage,
            SnapshotBudget {
                max_bytes: 4096,
                max_entries: 32,
                max_depth: 4,
            },
            SnapshotPreference::PrivateCopy,
            &cancel,
        ) {
            Err(error) => error,
            Ok(_) => panic!("cancel should stop preparation"),
        };
        assert!(
            error.to_string().contains("snapshot preparation cancelled"),
            "{error}"
        );
    }

    #[test]
    fn live_edit_during_preparation_keeps_the_committed_cut() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let source = base.join("source");
        let storage = base.join("storage");
        std::fs::create_dir(&source).unwrap();
        std::fs::create_dir(&storage).unwrap();
        std::fs::set_permissions(&storage, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(source.join("keep.txt"), b"v1").unwrap();
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                super::AFTER_SOURCE_COPY.with(|slot| slot.set(None));
            }
        }
        let _clear = Clear;
        super::AFTER_SOURCE_COPY.with(|slot| {
            slot.set(Some(|path| {
                std::fs::write(path.join("keep.txt"), b"v2").unwrap();
            }));
        });
        let budget = SnapshotBudget {
            max_bytes: 4096,
            max_entries: 32,
            max_depth: 4,
        };
        let snapshot = WorkspaceSnapshot::prepare(
            &[source.clone()],
            &storage,
            budget,
            SnapshotPreference::PrivateCopy,
        )
        .unwrap();
        let working = &snapshot.private.roots.values[0].working.path;
        assert_eq!(std::fs::read(working.join("keep.txt")).unwrap(), b"v1");
        assert_eq!(std::fs::read(source.join("keep.txt")).unwrap(), b"v2");
        drop(snapshot);
        let again = WorkspaceSnapshot::prepare(
            &[source.clone()],
            &storage,
            budget,
            SnapshotPreference::PrivateCopy,
        )
        .unwrap();
        let working = &again.private.roots.values[0].working.path;
        assert_eq!(std::fs::read(working.join("keep.txt")).unwrap(), b"v2");
        std::fs::write(source.join("keep.txt"), b"v3").unwrap();
        assert_eq!(std::fs::read(working.join("keep.txt")).unwrap(), b"v2");
    }
}

#[cfg(unix)]
pub(crate) fn file_identity(f: &File) -> Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = f.metadata()?;
    Ok((m.dev(), m.ino()))
}
#[cfg(unix)]
fn mode(m: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    m.permissions().mode() & 0o7777
}
#[cfg(unix)]
fn set_mode(f: &File, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    f.set_permissions(std::fs::Permissions::from_mode(mode))?;
    Ok(())
}
#[cfg(unix)]
fn check_private(dir: &Dir) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = dir.metadata()?;
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
        bail!("snapshot storage must be owned by this user with mode 0700");
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn file_identity(f: &File) -> Result<(u64, u64)> {
    Ok(crate::snapshot_fs::file_identity(f)?)
}
#[cfg(windows)]
fn mode(m: &std::fs::Metadata) -> u32 {
    if m.permissions().readonly() {
        0o444
    } else {
        0o666
    }
}
#[cfg(windows)]
fn set_mode(f: &File, mode: u32) -> Result<()> {
    let mut permissions = f.metadata()?.permissions();
    permissions.set_readonly(mode & 0o200 == 0);
    f.set_permissions(permissions)?;
    Ok(())
}
#[cfg(windows)]
fn check_private(dir: &Dir) -> Result<()> {
    crate::snapshot_fs::check_private(dir).map_err(Into::into)
}

#[cfg(all(test, unix))]
mod admission_owner_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    fn fixture() -> (tempfile::TempDir, WorkspaceSnapshot, std::path::PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let source = base.join("source");
        let storage = base.join("storage");
        std::fs::create_dir(&source).unwrap();
        std::fs::create_dir(&storage).unwrap();
        std::fs::set_permissions(&storage, std::fs::Permissions::from_mode(0o700)).unwrap();
        let snapshot = WorkspaceSnapshot::prepare(
            &[source],
            &storage,
            SnapshotBudget {
                max_bytes: 1024 * 1024,
                max_entries: 32,
                max_depth: 4,
            },
            SnapshotPreference::PrivateCopy,
        )
        .unwrap();
        (temp, snapshot, base.join("candidate"))
    }

    fn rejected(snapshot: &mut WorkspaceSnapshot, candidate: &Path) {
        let before = snapshot.stats();
        let mut called = false;
        assert!(snapshot
            .append_roots_checked(&[candidate.to_owned()], |_, _| {
                called = true;
                Ok(())
            })
            .is_err());
        assert!(!called, "host callback must not bypass a live owner");
        assert_eq!(snapshot.stats(), before);
        assert_eq!(snapshot.lease().unwrap().roots().count(), 1);
    }

    #[test]
    fn starting_unknown_and_unreleased_owners_block_admission() {
        let (_temp, mut snapshot, candidate) = fixture();
        std::fs::create_dir(&candidate).unwrap();
        let lease = snapshot.lease().unwrap();

        let starting = Arc::new(crate::EffectiveOsGrants::default());
        lease.register_owner(&starting);
        rejected(&mut snapshot, &candidate);
        drop(starting);
        assert!(snapshot.effective_grants().is_empty());

        let unknown = Arc::new(crate::EffectiveOsGrants::default());
        unknown.unknown("cleanup was not proved");
        unknown.ready();
        lease.register_owner(&unknown);
        rejected(&mut snapshot, &candidate);
        drop(unknown);

        let active = Arc::new(crate::EffectiveOsGrants::default());
        active.allow(&candidate, None, "test read").unwrap();
        active.ready();
        lease.register_owner(&active);
        rejected(&mut snapshot, &candidate);
        active.released();
        assert!(snapshot.append_roots(&[candidate]).unwrap().len() == 1);
        assert_eq!(snapshot.lease().unwrap().roots().count(), 2);
    }
}
