//! Tool-facing pipes and control for native and isolated process owners.

use std::io;
use std::process::ExitStatus;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

pub use crate::process_control::ProcessControl;
use crate::spawn::SandboxedChild;

pub const MAX_CAPTURE_BYTES: usize = 1024 * 1024;

pub type ProcessInput = Box<dyn AsyncWrite + Unpin + Send>;
pub type ProcessOutput = Box<dyn AsyncRead + Unpin + Send>;

/// Retains the actual child owner while its pipes are used by a tool or service.
pub struct ManagedChild {
    pub stdin: Option<ProcessInput>,
    pub stdout: Option<ProcessOutput>,
    pub stderr: Option<ProcessOutput>,
    // The group guard must drop before its unreaped child owner.
    group: Option<crate::group_kill::GroupGuard>,
    control: ProcessControl,
    owner: Owner,
}

enum Owner {
    Native(tokio::process::Child),
    Isolated(SandboxedChild),
}

impl From<tokio::process::Child> for ManagedChild {
    fn from(mut child: tokio::process::Child) -> Self {
        let control = ProcessControl::native(child.id(), false);
        Self {
            stdin: child
                .stdin
                .take()
                .map(|pipe| Box::new(pipe) as ProcessInput),
            stdout: child
                .stdout
                .take()
                .map(|pipe| Box::new(pipe) as ProcessOutput),
            stderr: child
                .stderr
                .take()
                .map(|pipe| Box::new(pipe) as ProcessOutput),
            group: None,
            control,
            owner: Owner::Native(child),
        }
    }
}

impl From<SandboxedChild> for ManagedChild {
    fn from(mut child: SandboxedChild) -> Self {
        let control = child.control();
        Self {
            stdin: child
                .stdin
                .take()
                .map(|pipe| Box::new(pipe) as ProcessInput),
            stdout: child
                .stdout
                .take()
                .map(|pipe| Box::new(pipe) as ProcessOutput),
            stderr: child
                .stderr
                .take()
                .map(|pipe| Box::new(pipe) as ProcessOutput),
            group: None,
            control,
            owner: Owner::Isolated(child),
        }
    }
}

#[cfg(unix)]
fn leader_exited(pid: u32) -> io::Result<bool> {
    // SAFETY: waitid writes into a valid siginfo, zeroed for WNOHANG.
    // WNOWAIT keeps the leader's PID reserved until our subsequent wait.
    let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    // Darwin can report CLD_STOPPED with WEXITED | WNOWAIT. Treating
    // that notification as exit would drop the process-group guard and
    // kill the job the user just paused. Only terminal states are final.
    Ok(info.si_signo == libc::SIGCHLD
        && matches!(
            info.si_code,
            libc::CLD_EXITED | libc::CLD_KILLED | libc::CLD_DUMPED
        ))
}

impl ManagedChild {
    pub fn effective_grants(&self) -> Option<std::sync::Arc<crate::EffectiveOsGrants>> {
        match &self.owner {
            Owner::Native(_) => None,
            Owner::Isolated(child) => child.effective_grants(),
        }
    }

    /// Adopt a native child started with `process_group(0)` on Unix.
    pub fn from_process_group(child: tokio::process::Child) -> Self {
        let mut process = Self::from(child);
        process.group = Some(crate::group_kill::GroupGuard::new(process.id()));
        process.control = ProcessControl::native(process.id(), true);
        process
    }

    pub fn control(&self) -> ProcessControl {
        self.control.clone()
    }

    /// Isolated children can be killed while `wait` holds this value.
    pub fn cancellation(&self) -> Option<Arc<AtomicBool>> {
        match &self.owner {
            Owner::Isolated(child) => Some(child.cancellation()),
            Owner::Native(_) => None,
        }
    }

    pub fn is_isolated(&self) -> bool {
        matches!(self.owner, Owner::Isolated(_))
    }

    pub fn id(&self) -> Option<u32> {
        match &self.owner {
            Owner::Native(child) => child.id(),
            Owner::Isolated(child) => child.id(),
        }
    }

    /// Observe owner completion, including isolated process-tree cleanup.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match &mut self.owner {
            Owner::Native(child) => {
                let status = self.control.observe_exit(|| child.try_wait());
                if !matches!(status, Ok(None)) {
                    if let Some(group) = &mut self.group {
                        group.disarm();
                    }
                }
                status
            }
            Owner::Isolated(child) => child.try_wait(),
        }
    }

    pub fn start_kill(&mut self) -> io::Result<()> {
        self.control.close();
        drop(self.group.take());
        match &mut self.owner {
            Owner::Native(child) => child.start_kill(),
            Owner::Isolated(child) => child.start_kill(),
        }
    }

    /// A finite job owns its group even when the shell exits first. Unlike
    /// wait(), terminate remaining members before releasing the leader's PID.
    pub async fn wait_job(&mut self) -> io::Result<ExitStatus> {
        #[cfg(unix)]
        if let (Some(pid), Some(group)) = (self.id(), &mut self.group) {
            loop {
                match leader_exited(pid) {
                    Ok(false) => tokio::time::sleep(Duration::from_millis(20)).await,
                    Ok(true) => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => {
                        self.control.close();
                        if error.raw_os_error() == Some(libc::ECHILD) {
                            group.disarm();
                        }
                        return Err(error);
                    }
                }
            }
            self.control.close();
            drop(self.group.take());
        }
        self.wait().await
    }

    /// Wait for the retained owner rather than a PID-based liveness estimate.
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        match &mut self.owner {
            Owner::Native(child) => {
                use std::future::Future;
                let wait = child.wait();
                tokio::pin!(wait);
                let status =
                    std::future::poll_fn(|cx| self.control.poll_exit(|| wait.as_mut().poll(cx)))
                        .await;
                if let Some(group) = &mut self.group {
                    group.disarm();
                }
                status
            }
            Owner::Isolated(child) => child.wait().await,
        }
    }

    pub async fn kill(&mut self) -> io::Result<ExitStatus> {
        self.start_kill()?;
        self.wait().await
    }

    /// Drain bounded stdout/stderr while supervising timeout and actual cleanup.
    pub async fn output(mut self, timeout: Duration) -> io::Result<crate::CommandOutput> {
        let started = Instant::now();
        self.stdin.take();
        let stdout = self.stdout.take();
        let stderr = self.stderr.take();

        let wait = async {
            match tokio::time::timeout(timeout, self.wait()).await {
                Ok(status) => status.map(|status| (status, false)),
                Err(_) => self.kill().await.map(|status| (status, true)),
            }
        };
        let result = tokio::try_join!(wait, capture_pair(stdout, stderr));
        let ((status, is_timeout), (stdout, stderr)) = match result {
            Ok(output) => output,
            Err(error) => {
                self.kill().await?;
                return Err(error);
            }
        };
        if matches!(&self.owner, Owner::Isolated(child) if child.rss_limit_exceeded()) {
            return Err(io::Error::other(
                "isolated process exceeded its memory limit",
            ));
        }
        Ok(crate::CommandOutput {
            status: status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
            is_timeout,
            sandbox_denials: Vec::new(),
            peak_memory_mb: None,
            elapsed_ms: started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
        })
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        self.control.close();
    }
}

/// Drain both pipes even after reaching the shared budget so a verbose
/// child cannot stall on a full pipe. Keep the original exit status.
pub(crate) async fn bounded_output(
    mut child: tokio::process::Child,
) -> io::Result<std::process::Output> {
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing stdout pipe"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing stderr pipe"))?;
    drop(child.stdin.take());
    let (stdout, stderr) = capture_pair(Some(stdout), Some(stderr)).await?;
    let status = child.wait().await?;
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

const HALF: usize = MAX_CAPTURE_BYTES / 2;
const GAP: &[u8] = b"\n[output truncated at capture limit]\n";

// Each pipe can borrow the other's unused share. Keep at most one budget per
// pipe until EOF, then split the final budget independently of read order.
#[derive(Default)]
struct Capture {
    head: Vec<u8>,
    tail: std::collections::VecDeque<u8>,
    truncated: bool,
}

impl Capture {
    fn finish(mut self, budget: usize) -> Vec<u8> {
        self.head.extend(self.tail);
        if self.truncated || self.head.len() > budget {
            let prefix = (budget - GAP.len()) / 2;
            let suffix = budget - GAP.len() - prefix;
            let start = self.head.len() - suffix;
            self.head.copy_within(start.., prefix + GAP.len());
            self.head[prefix..prefix + GAP.len()].copy_from_slice(GAP);
            self.head.truncate(budget);
        }
        self.head
    }
}

async fn capture_pair(
    stdout: Option<impl AsyncRead + Unpin>,
    stderr: Option<impl AsyncRead + Unpin>,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let (out, err) = tokio::try_join!(capture(stdout), capture(stderr))?;
    let out_budget = MAX_CAPTURE_BYTES - err.head.len();
    let err_budget = MAX_CAPTURE_BYTES - out.head.len();
    Ok((out.finish(out_budget), err.finish(err_budget)))
}

async fn capture(pipe: Option<impl AsyncRead + Unpin>) -> io::Result<Capture> {
    let mut output = Capture::default();
    let Some(mut pipe) = pipe else {
        return Ok(output);
    };
    let mut buffer = [0; 8192];
    loop {
        let read = pipe.read(&mut buffer).await?;
        if read == 0 {
            return Ok(output);
        }
        let split = read.min(HALF - output.head.len());
        output.head.extend_from_slice(&buffer[..split]);
        let extra = (output.tail.len() + read - split).saturating_sub(HALF);
        output.truncated |= extra != 0;
        output.tail.drain(..extra);
        output.tail.extend(&buffer[split..read]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;

    #[cfg(unix)]
    #[tokio::test]
    async fn bounded_output_drains_both_streams_and_preserves_status() {
        let child = tokio::process::Command::new("/bin/sh")
            .args([
                "-c",
                "printf out; head -c 1100000 /dev/zero; printf end-out; \
                 { printf err; head -c 1100000 /dev/zero; printf end-err; } >&2; exit 7",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let out = bounded_output(child).await.unwrap();
        assert_eq!(out.status.code(), Some(7));
        assert_eq!(out.stdout.len(), HALF);
        assert_eq!(out.stderr.len(), HALF);
        assert!(out.stdout.starts_with(b"out") && out.stdout.ends_with(b"end-out"));
        assert!(out.stderr.starts_with(b"err") && out.stderr.ends_with(b"end-err"));
    }

    #[tokio::test]
    async fn capture_shares_unused_budget_without_truncating_exact_fit() {
        let large = vec![b'x'; MAX_CAPTURE_BYTES - 3];
        let (out, err) = capture_pair(Some(&b"abc"[..]), Some(large.as_slice()))
            .await
            .unwrap();
        assert_eq!(out, b"abc");
        assert_eq!(err, large);
    }

    #[tokio::test]
    async fn native_pipes_status_and_reaping_remain_available() {
        #[cfg(windows)]
        let mut command = {
            let mut command = tokio::process::Command::new("cmd.exe");
            command.args(["/c", "echo native-stdout&echo native-stderr 1>&2"]);
            command
        };
        #[cfg(not(windows))]
        let mut command = {
            let mut command = tokio::process::Command::new("/bin/sh");
            command.args(["-c", "printf native-stdout; printf native-stderr >&2"]);
            command
        };
        let mut child = ManagedChild::from(
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap(),
        );
        assert!(!child.is_isolated());
        assert!(child.id().is_some());
        child.stdin.take();
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let mut out = String::new();
        let mut err = String::new();
        let (status, out_result, err_result) = tokio::join!(
            child.wait(),
            stdout.read_to_string(&mut out),
            stderr.read_to_string(&mut err),
        );
        assert!(status.unwrap().success());
        out_result.unwrap();
        err_result.unwrap();
        assert_eq!(out.trim(), "native-stdout");
        assert_eq!(err.trim(), "native-stderr");
        assert!(child.try_wait().unwrap().unwrap().success());
        assert!(child.id().is_none());
    }

    #[cfg(unix)]
    fn shell(script: &str) -> ManagedChild {
        tokio::process::Command::new("/bin/sh")
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
            .into()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn capture_times_out_and_reaps_before_returning_partial_output() {
        let child = shell("printf ready; while :; do :; done");
        let pid = child.id().unwrap();
        let output = child.output(Duration::from_millis(50)).await.unwrap();
        assert!(output.is_timeout);
        assert_eq!(output.stdout, "ready");
        assert_ne!(output.status, 0);
        assert_eq!(unsafe { libc::kill(pid as i32, 0) }, -1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn capture_keeps_late_diagnostics_and_exit_status() {
        let child =
            shell("printf start; head -c 1100000 /dev/zero; printf end; printf late >&2; exit 9");
        let out = child.output(Duration::from_secs(5)).await.unwrap();
        assert_eq!(out.status, 9);
        assert_eq!(out.stderr, "late");
        assert_eq!(out.stdout.len() + out.stderr.len(), MAX_CAPTURE_BYTES);
        assert!(out.stdout.starts_with("start") && out.stdout.ends_with("end"));
        assert!(out.stdout.contains("[output truncated at capture limit]"));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn native_control_is_invalidated_by_reaping() {
        let mut child = shell("while :; do :; done");
        let control = child.control();
        control.set_paused(true).unwrap();
        assert!(child.try_wait().unwrap().is_none());
        control.set_paused(false).unwrap();
        assert!(!child.kill().await.unwrap().success());
        assert!(control.set_paused(true).is_err());
    }
}
