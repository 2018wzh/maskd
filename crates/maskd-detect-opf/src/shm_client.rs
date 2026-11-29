//! Zero-copy shared-memory + control-channel client and auto-respawning
//! two-pool worker scheduler (`normal_pool` <32K tokens, `bulk_pool` >=32K tokens).
//!
//! `OpfWorkerPool` manages isolated C++17 `opf-worker` child processes over one
//! shared window buffer and a byte-stream control channel:
//!
//! * Linux/macOS: POSIX shared memory (`/dev/shm` or `$TMPDIR`) + Unix domain socket.
//! * Windows: named shared memory (`Local\...`) + named pipe.
//!
//! Other platforms get a stub so the proxy binary and deterministic rules still
//! build and run in rules-only mode.

use maskd_core::{MaskdError, OpfDeviceKind, Result};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::time::Instant;

pub const SHM_MAGIC: u32 = 0x4D53_4B44; // "MSKD"
pub const SHM_ABI_VERSION: u32 = 1;
pub const MAX_WINDOW_TOKENS: usize = 4096;
pub const NUM_OPF_CLASSES: usize = 33;

#[repr(C, align(64))]
pub struct ShmWindowSlot {
    pub magic: u32,
    pub abi_version: u32,
    pub worker_gen: u64,
    pub task_id: u64,
    pub n_tokens: u32,
    pub n_classes: u32,
    pub status: u32,
    pub reserved: u32,
    pub token_ids: [i32; MAX_WINDOW_TOKENS],
    pub logprobs: [f32; MAX_WINDOW_TOKENS * NUM_OPF_CLASSES],
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct UdsControlFrame {
    pub magic: u32,
    pub n_tokens: u32,
    pub worker_gen: u64,
    pub task_id: u64,
    pub status: u32,
    pub flags: u32,
}

const _: () = assert!(std::mem::size_of::<UdsControlFrame>() == 32);

#[derive(Clone)]
pub struct WorkerSpawnSpec {
    pub worker_bin: PathBuf,
    pub model_gguf: PathBuf,
    pub device: OpfDeviceKind,
    pub threads_per_worker: usize,
}

#[cfg(unix)]
mod unix_impl {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;
    use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
    use tokio::time::timeout;
    use uuid::Uuid;

    struct ShmMapping {
        path: PathBuf,
        ptr: *mut ShmWindowSlot,
    }

    // SAFETY: Access to `ptr` is strictly serialized per worker slot under the worker's async `Mutex`.
    unsafe impl Send for ShmMapping {}
    unsafe impl Sync for ShmMapping {}

    impl ShmMapping {
        fn create_shm(name: &str) -> Result<Self> {
            // Prefer `/dev/shm` on Linux for RAM-backed IPC; fall back to system temp dir on macOS/BSD.
            let shm_dir = if Path::new("/dev/shm").is_dir() {
                PathBuf::from("/dev/shm")
            } else {
                std::env::temp_dir()
            };
            let path = shm_dir.join(name);
            let c_path = std::ffi::CString::new(path.to_string_lossy().as_bytes())
                .map_err(|e| MaskdError::Internal(format!("invalid shm path: {e}")))?;
            let size = std::mem::size_of::<ShmWindowSlot>();

            unsafe {
                let fd = libc::open(
                    c_path.as_ptr(),
                    libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
                    0o600,
                );
                if fd < 0 {
                    return Err(MaskdError::ServiceUnavailable {
                        code: "maskd_shm_unavailable",
                        message: format!(
                            "failed creating SHM {}: {}",
                            path.display(),
                            std::io::Error::last_os_error()
                        ),
                    });
                }
                if libc::ftruncate(fd, size as libc::off_t) != 0 {
                    let err = std::io::Error::last_os_error();
                    libc::close(fd);
                    let _ = std::fs::remove_file(&path);
                    return Err(MaskdError::ServiceUnavailable {
                        code: "maskd_shm_unavailable",
                        message: format!("ftruncate shm failed: {err}"),
                    });
                }
                let ptr = libc::mmap(
                    std::ptr::null_mut(),
                    size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd,
                    0,
                );
                libc::close(fd);
                if ptr == libc::MAP_FAILED {
                    let err = std::io::Error::last_os_error();
                    let _ = std::fs::remove_file(&path);
                    return Err(MaskdError::ServiceUnavailable {
                        code: "maskd_shm_unavailable",
                        message: format!("mmap shm failed: {err}"),
                    });
                }
                std::ptr::write_bytes(ptr, 0, size);
                let slot = &mut *(ptr as *mut ShmWindowSlot);
                slot.magic = SHM_MAGIC;
                slot.abi_version = SHM_ABI_VERSION;
                Ok(Self {
                    path,
                    ptr: slot as *mut ShmWindowSlot,
                })
            }
        }

        fn slot_mut(&mut self) -> &mut ShmWindowSlot {
            unsafe { &mut *self.ptr }
        }
    }

    impl Drop for ShmMapping {
        fn drop(&mut self) {
            unsafe {
                libc::munmap(
                    self.ptr as *mut libc::c_void,
                    std::mem::size_of::<ShmWindowSlot>(),
                );
            }
            let _ = std::fs::remove_file(&self.path);
        }
    }

    struct ManagedWorker {
        id: String,
        spec: WorkerSpawnSpec,
        uds_path: PathBuf,
        shm: ShmMapping,
        child: Option<Child>,
        stream: Option<UnixStream>,
        worker_gen: u64,
        next_task_id: u64,
        respawn_count: Arc<AtomicU64>,
    }

    impl ManagedWorker {
        fn new(id: String, spec: WorkerSpawnSpec, respawn_count: Arc<AtomicU64>) -> Result<Self> {
            let uid = Uuid::new_v4().simple().to_string();
            // Keep UDS path short under `/tmp` to respect macOS 104-byte `sockaddr_un.sun_path` limit.
            let uds_path = PathBuf::from(format!("/tmp/maskd_opf_{id}_{uid}.sock"));
            let shm = ShmMapping::create_shm(&format!("maskd_opf_{id}_{uid}"))?;
            let mut w = Self {
                id,
                spec,
                uds_path,
                shm,
                child: None,
                stream: None,
                worker_gen: 0,
                next_task_id: 1,
                respawn_count,
            };
            w.spawn_and_connect()?;
            Ok(w)
        }

        fn spawn_and_connect(&mut self) -> Result<()> {
            if let Some(mut old) = self.child.take() {
                let _ = old.kill();
                let _ = old.wait();
            }
            self.stream = None;
            let _ = std::fs::remove_file(&self.uds_path);

            self.worker_gen += 1;
            let device_str = match self.spec.device {
                OpfDeviceKind::Cpu => "cpu",
                OpfDeviceKind::Cuda => "cuda",
                OpfDeviceKind::Auto => "gpu",
            };

            let mut cmd = Command::new(&self.spec.worker_bin);
            cmd.arg("--socket")
                .arg(&self.uds_path)
                .arg("--shm")
                .arg(&self.shm.path)
                .arg("--model")
                .arg(&self.spec.model_gguf)
                .arg("--device")
                .arg(device_str)
                .arg("--threads")
                .arg(self.spec.threads_per_worker.max(1).to_string())
                .arg("--gen")
                .arg(self.worker_gen.to_string())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit());

            let mut child = cmd.spawn().map_err(|e| MaskdError::ServiceUnavailable {
                code: "maskd_detect_unavailable",
                message: format!(
                    "failed spawning opf-worker '{}': {e}",
                    self.spec.worker_bin.display()
                ),
            })?;

            let stdout = child.stdout.take().ok_or_else(|| MaskdError::ServiceUnavailable {
                code: "maskd_detect_unavailable",
                message: "opf-worker missing stdout readiness pipe".into(),
            })?;
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            reader.read_line(&mut line).map_err(|e| MaskdError::ServiceUnavailable {
                code: "maskd_detect_unavailable",
                message: format!("opf-worker failed before ready: {e}"),
            })?;
            if !line.starts_with("READY ") {
                let _ = child.kill();
                let _ = child.wait();
                return Err(MaskdError::ServiceUnavailable {
                    code: "maskd_detect_unavailable",
                    message: format!("opf-worker unexpected startup banner: {}", line.trim()),
                });
            }

            self.child = Some(child);
            tracing::info!(worker_id = %self.id, gen = self.worker_gen, "opf-worker ready");
            Ok(())
        }

        async fn ensure_connected(&mut self) -> Result<()> {
            let needs_respawn = match &mut self.child {
                None => true,
                Some(c) => matches!(c.try_wait(), Ok(Some(_)) | Err(_)),
            };
            if needs_respawn {
                self.spawn_and_connect()?;
            }
            if self.stream.is_none() {
                let s = UnixStream::connect(&self.uds_path).await.map_err(|e| {
                    MaskdError::ServiceUnavailable {
                        code: "maskd_detect_unavailable",
                        message: format!("connect opf-worker uds failed: {e}"),
                    }
                })?;
                self.stream = Some(s);
            }
            Ok(())
        }

        /// Execute one zero-copy SHM window forward pass with per-window timeout.
        /// Auto-respawns & retries once if worker died; kills & respawns without retry on timeout.
        async fn run_window(
            &mut self,
            token_ids: &[i32],
            window_timeout: std::time::Duration,
        ) -> Result<Vec<f32>> {
            if token_ids.is_empty() || token_ids.len() > MAX_WINDOW_TOKENS {
                return Err(MaskdError::Internal(format!(
                    "invalid window token count {}",
                    token_ids.len()
                )));
            }

            for attempt in 0..2 {
                if let Err(e) = self.ensure_connected().await {
                    if attempt == 1 {
                        return Err(e);
                    }
                    continue;
                }
                let generation = self.worker_gen;
                let task_id = self.next_task_id;
                self.next_task_id += 1;

                {
                    let slot = self.shm.slot_mut();
                    slot.magic = SHM_MAGIC;
                    slot.abi_version = SHM_ABI_VERSION;
                    slot.worker_gen = generation;
                    slot.task_id = task_id;
                    slot.n_tokens = token_ids.len() as u32;
                    slot.n_classes = NUM_OPF_CLASSES as u32;
                    slot.status = 0;
                    slot.token_ids[..token_ids.len()].copy_from_slice(token_ids);
                }
                std::sync::atomic::fence(Ordering::Release);

                let req = UdsControlFrame {
                    magic: SHM_MAGIC,
                    n_tokens: token_ids.len() as u32,
                    worker_gen: generation,
                    task_id,
                    status: 0,
                    flags: 0,
                };
                let req_bytes = unsafe {
                    std::slice::from_raw_parts(
                        (&req as *const UdsControlFrame) as *const u8,
                        std::mem::size_of::<UdsControlFrame>(),
                    )
                };

                let stream = self.stream.as_mut().unwrap();
                let io_timeout = window_timeout.max(std::time::Duration::from_millis(50));
                match timeout(io_timeout, stream.write_all(req_bytes)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => {
                        self.stream = None;
                        self.respawn_count.fetch_add(1, Ordering::Relaxed);
                        self.spawn_and_connect()?;
                        continue;
                    }
                    Err(_) => {
                        self.stream = None;
                        self.respawn_count.fetch_add(1, Ordering::Relaxed);
                        let _ = self.spawn_and_connect();
                        return Err(MaskdError::ServiceUnavailable {
                            code: "maskd_detect_timeout",
                            message: format!(
                                "OPF window write exceeded timeout ({}ms)",
                                io_timeout.as_millis()
                            ),
                        });
                    }
                }

                let mut resp_bytes = [0u8; std::mem::size_of::<UdsControlFrame>()];
                match timeout(io_timeout, stream.read_exact(&mut resp_bytes)).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) => {
                        self.stream = None;
                        self.respawn_count.fetch_add(1, Ordering::Relaxed);
                        self.spawn_and_connect()?;
                        continue;
                    }
                    Err(_) => {
                        self.stream = None;
                        self.respawn_count.fetch_add(1, Ordering::Relaxed);
                        let _ = self.spawn_and_connect();
                        return Err(MaskdError::ServiceUnavailable {
                            code: "maskd_detect_timeout",
                            message: format!(
                                "OPF window forward exceeded timeout ({}ms)",
                                io_timeout.as_millis()
                            ),
                        });
                    }
                }

                let resp: UdsControlFrame = unsafe {
                    std::ptr::read_unaligned(resp_bytes.as_ptr() as *const UdsControlFrame)
                };
                std::sync::atomic::fence(Ordering::Acquire);

                if resp.magic != SHM_MAGIC
                    || resp.worker_gen != generation
                    || resp.task_id != task_id
                    || resp.status != 0
                {
                    self.stream = None;
                    if attempt == 0 {
                        self.respawn_count.fetch_add(1, Ordering::Relaxed);
                        self.spawn_and_connect()?;
                        continue;
                    }
                    return Err(MaskdError::ServiceUnavailable {
                        code: "maskd_detect_unavailable",
                        message: format!("opf-worker returned error status {}", resp.status),
                    });
                }

                let n_floats = token_ids.len() * NUM_OPF_CLASSES;
                let slot = self.shm.slot_mut();
                let mut out = Vec::with_capacity(n_floats);
                out.extend_from_slice(&slot.logprobs[..n_floats]);
                return Ok(out);
            }

            Err(MaskdError::ServiceUnavailable {
                code: "maskd_detect_unavailable",
                message: "opf-worker failed after respawn retry".into(),
            })
        }
    }

    impl Drop for ManagedWorker {
        fn drop(&mut self) {
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            let _ = std::fs::remove_file(&self.uds_path);
        }
    }

    struct WorkerSlot {
        worker: Mutex<ManagedWorker>,
    }

    /// Two-pool bounded worker manager enforcing the 2000ms pre-scan queue deadline.
    pub struct OpfWorkerPool {
        normal_workers: Vec<Arc<WorkerSlot>>,
        bulk_workers: Vec<Arc<WorkerSlot>>,
        normal_sem: Arc<Semaphore>,
        bulk_sem: Arc<Semaphore>,
        normal_rr: AtomicU64,
        bulk_rr: AtomicU64,
        bulk_threshold_tokens: usize,
        pub respawn_count: Arc<AtomicU64>,
    }

    pub struct PoolLease {
        slot: Arc<WorkerSlot>,
        _permit: OwnedSemaphorePermit,
    }

    impl OpfWorkerPool {
        pub fn spawn(
            spec: WorkerSpawnSpec,
            normal_count: usize,
            bulk_count: usize,
            bulk_threshold_tokens: usize,
        ) -> Result<Self> {
            let nc = normal_count.max(1);
            let bc = bulk_count;
            let respawn_count = Arc::new(AtomicU64::new(0));

            let mut normal_workers = Vec::with_capacity(nc);
            for i in 0..nc {
                let w = ManagedWorker::new(
                    format!("norm-{i}"),
                    spec.clone(),
                    Arc::clone(&respawn_count),
                )?;
                normal_workers.push(Arc::new(WorkerSlot {
                    worker: Mutex::new(w),
                }));
            }

            let mut bulk_workers = Vec::with_capacity(bc);
            for i in 0..bc {
                let w = ManagedWorker::new(
                    format!("bulk-{i}"),
                    spec.clone(),
                    Arc::clone(&respawn_count),
                )?;
                bulk_workers.push(Arc::new(WorkerSlot {
                    worker: Mutex::new(w),
                }));
            }

            Ok(Self {
                normal_workers,
                bulk_workers,
                normal_sem: Arc::new(Semaphore::new(nc)),
                bulk_sem: Arc::new(Semaphore::new(bc)),
                normal_rr: AtomicU64::new(0),
                bulk_rr: AtomicU64::new(0),
                bulk_threshold_tokens,
                respawn_count,
            })
        }

        pub fn worker_count(&self) -> (usize, usize) {
            (self.normal_workers.len(), self.bulk_workers.len())
        }

        /// Acquire a worker lease strictly within `queue_deadline` (default 2000ms).
        pub async fn acquire_lease(
            &self,
            total_tokens: usize,
            queue_deadline: Instant,
        ) -> Result<PoolLease> {
            let is_bulk =
                !self.bulk_workers.is_empty() && total_tokens >= self.bulk_threshold_tokens;
            let sem = if is_bulk {
                Arc::clone(&self.bulk_sem)
            } else {
                Arc::clone(&self.normal_sem)
            };

            let now = Instant::now();
            if now >= queue_deadline {
                return Err(MaskdError::Overloaded {
                    code: "maskd_queue_deadline_exceeded",
                    message: "pre-scan worker queue deadline exceeded".into(),
                    retry_after_secs: 1,
                });
            }

            let permit = timeout(
                queue_deadline.saturating_duration_since(now),
                sem.acquire_owned(),
            )
            .await
            .map_err(|_| MaskdError::Overloaded {
                code: "maskd_queue_deadline_exceeded",
                message: "pre-scan worker queue wait exceeded deadline".into(),
                retry_after_secs: 1,
            })?
            .map_err(|_| MaskdError::ServiceUnavailable {
                code: "maskd_detect_unavailable",
                message: "worker semaphore closed".into(),
            })?;

            let slot = if is_bulk {
                let idx = (self.bulk_rr.fetch_add(1, Ordering::Relaxed) as usize)
                    % self.bulk_workers.len();
                Arc::clone(&self.bulk_workers[idx])
            } else {
                let idx = (self.normal_rr.fetch_add(1, Ordering::Relaxed) as usize)
                    % self.normal_workers.len();
                Arc::clone(&self.normal_workers[idx])
            };

            Ok(PoolLease {
                slot,
                _permit: permit,
            })
        }

        /// Warm up all workers with a tiny forward pass to verify model execution readiness.
        pub async fn warmup(&self) -> Result<()> {
            for slot in self.normal_workers.iter().chain(self.bulk_workers.iter()) {
                let mut w = slot.worker.lock().await;
                let _ = w
                    .run_window(&[1i32, 2i32, 3i32], std::time::Duration::from_secs(30))
                    .await?;
            }
            Ok(())
        }

        /// Check liveness of all workers.
        pub async fn is_healthy(&self) -> bool {
            for slot in self.normal_workers.iter().chain(self.bulk_workers.iter()) {
                let mut w = slot.worker.lock().await;
                if let Some(c) = &mut w.child {
                    if !matches!(c.try_wait(), Ok(None)) {
                        return false;
                    }
                } else {
                    return false;
                }
            }
            true
        }
    }

    impl PoolLease {
        pub async fn run_window(
            &self,
            token_ids: &[i32],
            window_timeout: std::time::Duration,
        ) -> Result<Vec<f32>> {
            let mut w = self.slot.worker.lock().await;
            w.run_window(token_ids, window_timeout).await
        }
    }
}

#[cfg(windows)]
mod windows_impl {
    //! Windows transport: named shared memory (`Local\...`) plus a named pipe.
    //!
    //! The frame layout, slot layout, worker lifecycle, and scheduling are the
    //! same as the Unix implementation; only the primitives differ. The worker
    //! creates the pipe instance before printing `READY`, so the client connects
    //! to an existing endpoint, and the shared mapping is created here first.

    use super::*;
    use std::io::{BufRead, BufReader};
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
    use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
    use tokio::time::timeout;
    use uuid::Uuid;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, FILE_MAP_ALL_ACCESS, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
        PAGE_READWRITE, UnmapViewOfFile,
    };

    /// Detached GUI process: a console window would flash on every respawn.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct ShmMapping {
        name: String,
        mapping: HANDLE,
        view: MEMORY_MAPPED_VIEW_ADDRESS,
        ptr: *mut ShmWindowSlot,
    }

    // SAFETY: `ptr` is only dereferenced while the owning worker slot's async
    // mutex is held, exactly as in the Unix implementation.
    unsafe impl Send for ShmMapping {}
    unsafe impl Sync for ShmMapping {}

    impl ShmMapping {
        fn create(name: &str) -> Result<Self> {
            let size = std::mem::size_of::<ShmWindowSlot>() as u64;
            let name_wide = wide(name);
            unsafe {
                let mapping = CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    std::ptr::null(),
                    PAGE_READWRITE,
                    (size >> 32) as u32,
                    size as u32,
                    name_wide.as_ptr(),
                );
                if mapping.is_null() {
                    return Err(MaskdError::ServiceUnavailable {
                        code: "maskd_shm_unavailable",
                        message: format!(
                            "failed creating shared mapping {name}: {}",
                            std::io::Error::last_os_error()
                        ),
                    });
                }
                let view = MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, size as usize);
                if view.Value.is_null() {
                    let error = std::io::Error::last_os_error();
                    CloseHandle(mapping);
                    return Err(MaskdError::ServiceUnavailable {
                        code: "maskd_shm_unavailable",
                        message: format!("failed mapping {name}: {error}"),
                    });
                }
                let ptr = view.Value as *mut ShmWindowSlot;
                std::ptr::write_bytes(ptr as *mut u8, 0, size as usize);
                Ok(Self {
                    name: name.to_string(),
                    mapping,
                    view,
                    ptr,
                })
            }
        }

        fn slot_mut(&mut self) -> &mut ShmWindowSlot {
            // SAFETY: the mapping is owned by this value and at least
            // `size_of::<ShmWindowSlot>()` bytes long.
            unsafe { &mut *self.ptr }
        }
    }

    impl Drop for ShmMapping {
        fn drop(&mut self) {
            unsafe {
                UnmapViewOfFile(self.view);
                CloseHandle(self.mapping);
            }
            // The mapping disappears once every handle closes; nothing to unlink.
            let _ = &self.name;
        }
    }

    struct ManagedWorker {
        id: String,
        spec: WorkerSpawnSpec,
        pipe_name: String,
        shm: ShmMapping,
        child: Option<Child>,
        stream: Option<NamedPipeClient>,
        worker_gen: u64,
        next_task_id: u64,
        respawn_count: Arc<AtomicU64>,
    }

    impl ManagedWorker {
        fn new(id: String, spec: WorkerSpawnSpec, respawn_count: Arc<AtomicU64>) -> Result<Self> {
            let uid = Uuid::new_v4().simple().to_string();
            let pipe_name = format!(r"\\.\pipe\maskd_opf_{id}_{uid}");
            let shm = ShmMapping::create(&format!(r"Local\maskd_opf_{id}_{uid}"))?;
            let mut worker = Self {
                id,
                spec,
                pipe_name,
                shm,
                child: None,
                stream: None,
                worker_gen: 0,
                next_task_id: 1,
                respawn_count,
            };
            worker.spawn_and_connect()?;
            Ok(worker)
        }

        fn spawn_and_connect(&mut self) -> Result<()> {
            if let Some(mut old) = self.child.take() {
                let _ = old.kill();
                let _ = old.wait();
            }
            self.stream = None;

            self.worker_gen += 1;
            let device_str = match self.spec.device {
                OpfDeviceKind::Cpu => "cpu",
                OpfDeviceKind::Cuda => "cuda",
                OpfDeviceKind::Auto => "gpu",
            };

            let mut cmd = Command::new(&self.spec.worker_bin);
            cmd.arg("--socket")
                .arg(&self.pipe_name)
                .arg("--shm")
                .arg(&self.shm.name)
                .arg("--model")
                .arg(&self.spec.model_gguf)
                .arg("--device")
                .arg(device_str)
                .arg("--threads")
                .arg(self.spec.threads_per_worker.max(1).to_string())
                .arg("--gen")
                .arg(self.worker_gen.to_string())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .creation_flags(CREATE_NO_WINDOW);

            let mut child = cmd.spawn().map_err(|e| MaskdError::ServiceUnavailable {
                code: "maskd_detect_unavailable",
                message: format!(
                    "failed spawning opf-worker '{}': {e}",
                    self.spec.worker_bin.display()
                ),
            })?;

            let stdout = child.stdout.take().ok_or_else(|| MaskdError::ServiceUnavailable {
                code: "maskd_detect_unavailable",
                message: "opf-worker missing stdout readiness pipe".into(),
            })?;
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            reader.read_line(&mut line).map_err(|e| MaskdError::ServiceUnavailable {
                code: "maskd_detect_unavailable",
                message: format!("opf-worker failed before ready: {e}"),
            })?;
            if !line.starts_with("READY ") {
                let _ = child.kill();
                let _ = child.wait();
                return Err(MaskdError::ServiceUnavailable {
                    code: "maskd_detect_unavailable",
                    message: format!("opf-worker unexpected startup banner: {}", line.trim()),
                });
            }

            self.child = Some(child);
            tracing::info!(worker_id = %self.id, gen = self.worker_gen, "opf-worker ready (named pipe)");
            Ok(())
        }

        async fn ensure_connected(&mut self) -> Result<()> {
            let needs_respawn = match &mut self.child {
                None => true,
                Some(c) => matches!(c.try_wait(), Ok(Some(_)) | Err(_)),
            };
            if needs_respawn {
                self.spawn_and_connect()?;
            }
            if self.stream.is_some() {
                return Ok(());
            }
            // The worker creates its pipe instance before announcing readiness, but
            // a respawn races that announcement with this connect attempt.
            let mut last = None;
            for _ in 0..100 {
                match ClientOptions::new().open(&self.pipe_name) {
                    Ok(stream) => {
                        self.stream = Some(stream);
                        return Ok(());
                    }
                    Err(error) => {
                        last = Some(error);
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
            Err(MaskdError::ServiceUnavailable {
                code: "maskd_detect_unavailable",
                message: format!(
                    "connect opf-worker pipe failed: {}",
                    last.map(|e| e.to_string()).unwrap_or_default()
                ),
            })
        }

        /// Execute one zero-copy window forward pass with a per-window timeout.
        /// Auto-respawns and retries once if the worker died; kills and respawns
        /// without retrying on timeout.
        async fn run_window(
            &mut self,
            token_ids: &[i32],
            window_timeout: std::time::Duration,
        ) -> Result<Vec<f32>> {
            if token_ids.is_empty() || token_ids.len() > MAX_WINDOW_TOKENS {
                return Err(MaskdError::Internal(format!(
                    "invalid window token count {}",
                    token_ids.len()
                )));
            }

            for attempt in 0..2 {
                if let Err(e) = self.ensure_connected().await {
                    if attempt == 1 {
                        return Err(e);
                    }
                    continue;
                }
                let generation = self.worker_gen;
                let task_id = self.next_task_id;
                self.next_task_id += 1;

                {
                    let slot = self.shm.slot_mut();
                    slot.magic = SHM_MAGIC;
                    slot.abi_version = SHM_ABI_VERSION;
                    slot.worker_gen = generation;
                    slot.task_id = task_id;
                    slot.n_tokens = token_ids.len() as u32;
                    slot.n_classes = NUM_OPF_CLASSES as u32;
                    slot.status = 0;
                    slot.token_ids[..token_ids.len()].copy_from_slice(token_ids);
                }
                std::sync::atomic::fence(Ordering::Release);

                let req = UdsControlFrame {
                    magic: SHM_MAGIC,
                    n_tokens: token_ids.len() as u32,
                    worker_gen: generation,
                    task_id,
                    status: 0,
                    flags: 0,
                };
                let req_bytes = unsafe {
                    std::slice::from_raw_parts(
                        (&req as *const UdsControlFrame) as *const u8,
                        std::mem::size_of::<UdsControlFrame>(),
                    )
                };

                let stream = self.stream.as_mut().unwrap();
                let io_timeout = window_timeout.max(Duration::from_millis(50));
                match timeout(io_timeout, stream.write_all(req_bytes)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => {
                        self.stream = None;
                        self.respawn_count.fetch_add(1, Ordering::Relaxed);
                        self.spawn_and_connect()?;
                        continue;
                    }
                    Err(_) => {
                        self.stream = None;
                        self.respawn_count.fetch_add(1, Ordering::Relaxed);
                        let _ = self.spawn_and_connect();
                        return Err(MaskdError::ServiceUnavailable {
                            code: "maskd_detect_timeout",
                            message: format!(
                                "OPF window write exceeded timeout ({}ms)",
                                io_timeout.as_millis()
                            ),
                        });
                    }
                }

                let mut resp_bytes = [0u8; std::mem::size_of::<UdsControlFrame>()];
                match timeout(io_timeout, stream.read_exact(&mut resp_bytes)).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) => {
                        self.stream = None;
                        self.respawn_count.fetch_add(1, Ordering::Relaxed);
                        self.spawn_and_connect()?;
                        continue;
                    }
                    Err(_) => {
                        self.stream = None;
                        self.respawn_count.fetch_add(1, Ordering::Relaxed);
                        let _ = self.spawn_and_connect();
                        return Err(MaskdError::ServiceUnavailable {
                            code: "maskd_detect_timeout",
                            message: format!(
                                "OPF window forward exceeded timeout ({}ms)",
                                io_timeout.as_millis()
                            ),
                        });
                    }
                }

                let resp: UdsControlFrame = unsafe {
                    std::ptr::read_unaligned(resp_bytes.as_ptr() as *const UdsControlFrame)
                };
                std::sync::atomic::fence(Ordering::Acquire);

                if resp.magic != SHM_MAGIC
                    || resp.worker_gen != generation
                    || resp.task_id != task_id
                    || resp.status != 0
                {
                    self.stream = None;
                    if attempt == 0 {
                        self.respawn_count.fetch_add(1, Ordering::Relaxed);
                        self.spawn_and_connect()?;
                        continue;
                    }
                    return Err(MaskdError::ServiceUnavailable {
                        code: "maskd_detect_unavailable",
                        message: format!("opf-worker returned error status {}", resp.status),
                    });
                }

                let n_floats = token_ids.len() * NUM_OPF_CLASSES;
                let slot = self.shm.slot_mut();
                let mut out = Vec::with_capacity(n_floats);
                out.extend_from_slice(&slot.logprobs[..n_floats]);
                return Ok(out);
            }

            Err(MaskdError::ServiceUnavailable {
                code: "maskd_detect_unavailable",
                message: "opf-worker failed after respawn retry".into(),
            })
        }
    }

    impl Drop for ManagedWorker {
        fn drop(&mut self) {
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    struct WorkerSlot {
        worker: Mutex<ManagedWorker>,
    }

    /// Two-pool bounded worker manager enforcing the 2000ms pre-scan queue deadline.
    pub struct OpfWorkerPool {
        normal_workers: Vec<Arc<WorkerSlot>>,
        bulk_workers: Vec<Arc<WorkerSlot>>,
        normal_sem: Arc<Semaphore>,
        bulk_sem: Arc<Semaphore>,
        normal_rr: AtomicU64,
        bulk_rr: AtomicU64,
        bulk_threshold_tokens: usize,
        pub respawn_count: Arc<AtomicU64>,
    }

    pub struct PoolLease {
        slot: Arc<WorkerSlot>,
        _permit: OwnedSemaphorePermit,
    }

    impl OpfWorkerPool {
        pub fn spawn(
            spec: WorkerSpawnSpec,
            normal_count: usize,
            bulk_count: usize,
            bulk_threshold_tokens: usize,
        ) -> Result<Self> {
            let nc = normal_count.max(1);
            let bc = bulk_count;
            let respawn_count = Arc::new(AtomicU64::new(0));

            let mut normal_workers = Vec::with_capacity(nc);
            for i in 0..nc {
                let worker = ManagedWorker::new(
                    format!("norm-{i}"),
                    spec.clone(),
                    Arc::clone(&respawn_count),
                )?;
                normal_workers.push(Arc::new(WorkerSlot {
                    worker: Mutex::new(worker),
                }));
            }

            let mut bulk_workers = Vec::with_capacity(bc);
            for i in 0..bc {
                let worker = ManagedWorker::new(
                    format!("bulk-{i}"),
                    spec.clone(),
                    Arc::clone(&respawn_count),
                )?;
                bulk_workers.push(Arc::new(WorkerSlot {
                    worker: Mutex::new(worker),
                }));
            }

            Ok(Self {
                normal_workers,
                bulk_workers,
                normal_sem: Arc::new(Semaphore::new(nc)),
                bulk_sem: Arc::new(Semaphore::new(bc)),
                normal_rr: AtomicU64::new(0),
                bulk_rr: AtomicU64::new(0),
                bulk_threshold_tokens,
                respawn_count,
            })
        }

        pub fn worker_count(&self) -> (usize, usize) {
            (self.normal_workers.len(), self.bulk_workers.len())
        }

        /// Acquire a worker lease strictly within `queue_deadline` (default 2000ms).
        pub async fn acquire_lease(
            &self,
            total_tokens: usize,
            queue_deadline: Instant,
        ) -> Result<PoolLease> {
            let is_bulk =
                !self.bulk_workers.is_empty() && total_tokens >= self.bulk_threshold_tokens;
            let sem = if is_bulk {
                Arc::clone(&self.bulk_sem)
            } else {
                Arc::clone(&self.normal_sem)
            };

            let now = Instant::now();
            if now >= queue_deadline {
                return Err(MaskdError::Overloaded {
                    code: "maskd_queue_deadline_exceeded",
                    message: "pre-scan worker queue deadline exceeded".into(),
                    retry_after_secs: 1,
                });
            }

            let permit = timeout(
                queue_deadline.saturating_duration_since(now),
                sem.acquire_owned(),
            )
            .await
            .map_err(|_| MaskdError::Overloaded {
                code: "maskd_queue_deadline_exceeded",
                message: "pre-scan worker queue wait exceeded deadline".into(),
                retry_after_secs: 1,
            })?
            .map_err(|_| MaskdError::ServiceUnavailable {
                code: "maskd_detect_unavailable",
                message: "worker semaphore closed".into(),
            })?;

            let slot = if is_bulk {
                let idx = (self.bulk_rr.fetch_add(1, Ordering::Relaxed) as usize)
                    % self.bulk_workers.len();
                Arc::clone(&self.bulk_workers[idx])
            } else {
                let idx = (self.normal_rr.fetch_add(1, Ordering::Relaxed) as usize)
                    % self.normal_workers.len();
                Arc::clone(&self.normal_workers[idx])
            };

            Ok(PoolLease {
                slot,
                _permit: permit,
            })
        }

        /// Warm up all workers with a tiny forward pass to verify model readiness.
        pub async fn warmup(&self) -> Result<()> {
            for slot in self.normal_workers.iter().chain(self.bulk_workers.iter()) {
                let mut worker = slot.worker.lock().await;
                let _ = worker
                    .run_window(&[1i32, 2i32, 3i32], Duration::from_secs(30))
                    .await?;
            }
            Ok(())
        }

        /// Check liveness of all workers.
        pub async fn is_healthy(&self) -> bool {
            for slot in self.normal_workers.iter().chain(self.bulk_workers.iter()) {
                let mut worker = slot.worker.lock().await;
                if let Some(child) = &mut worker.child {
                    if !matches!(child.try_wait(), Ok(None)) {
                        return false;
                    }
                } else {
                    return false;
                }
            }
            true
        }
    }

    impl PoolLease {
        pub async fn run_window(
            &self,
            token_ids: &[i32],
            window_timeout: std::time::Duration,
        ) -> Result<Vec<f32>> {
            let mut worker = self.slot.worker.lock().await;
            worker.run_window(token_ids, window_timeout).await
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod non_unix_impl {
    use super::*;

    /// Non-Unix stub for `OpfWorkerPool` (e.g., native Windows).
    /// All deterministic rules, proxy protocols, vault encryption, and Admin UI work natively.
    pub struct OpfWorkerPool {
        pub respawn_count: Arc<AtomicU64>,
    }

    pub struct PoolLease;

    impl OpfWorkerPool {
        pub fn spawn(
            _spec: WorkerSpawnSpec,
            _normal_count: usize,
            _bulk_count: usize,
            _bulk_threshold_tokens: usize,
        ) -> Result<Self> {
            Err(MaskdError::ServiceUnavailable {
                code: "maskd_detect_unavailable",
                message: "process-isolated OPF worker needs a shared-memory transport; this target provides neither POSIX shared memory (Unix) nor Win32 named shared memory (Windows)".into(),
            })
        }

        pub fn worker_count(&self) -> (usize, usize) {
            (0, 0)
        }

        pub async fn acquire_lease(
            &self,
            _total_tokens: usize,
            _queue_deadline: Instant,
        ) -> Result<PoolLease> {
            Err(MaskdError::ServiceUnavailable {
                code: "maskd_detect_unavailable",
                message: "OPF worker is unavailable on this platform".into(),
            })
        }

        pub async fn warmup(&self) -> Result<()> {
            Err(MaskdError::ServiceUnavailable {
                code: "maskd_detect_unavailable",
                message: "OPF worker is unavailable on this platform".into(),
            })
        }

        pub async fn is_healthy(&self) -> bool {
            false
        }
    }

    impl PoolLease {
        pub async fn run_window(
            &self,
            _token_ids: &[i32],
            _window_timeout: std::time::Duration,
        ) -> Result<Vec<f32>> {
            Err(MaskdError::ServiceUnavailable {
                code: "maskd_detect_unavailable",
                message: "OPF worker is unavailable on this platform".into(),
            })
        }
    }
}

#[cfg(unix)]
pub use unix_impl::{OpfWorkerPool, PoolLease};

#[cfg(windows)]
pub use windows_impl::{OpfWorkerPool, PoolLease};

#[cfg(not(any(unix, windows)))]
pub use non_unix_impl::{OpfWorkerPool, PoolLease};

pub fn ping_model_file(path: &Path) -> bool {
    path.exists() && path.is_file()
}
