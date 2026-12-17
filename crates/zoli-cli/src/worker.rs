use anyhow::{Context, Result};
use std::{
    io::Write,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use zoli_inspect::{Limits, Report};
use zoli_intel::{feed::read_bounded, model::Identity};

/// Run only this binary's parser worker; no package-provided executable is used.
pub fn inspect(bytes: &[u8], identity: Identity, limits: &Limits) -> Report {
    inspect_named(bytes, identity, None, limits)
}
/// Inspect with the exact artifact filename (required for wheels, whose
/// filename is part of the verified identity).
pub fn inspect_named(
    bytes: &[u8],
    identity: Identity,
    filename: Option<&str>,
    limits: &Limits,
) -> Report {
    match run(bytes, &identity, filename, limits) {
        Ok(report) => report,
        Err(_) => Report::failed(
            identity,
            bytes,
            limits,
            "inspection_worker_failed_or_exceeded_resource_budget",
        ),
    }
}
fn run(
    bytes: &[u8],
    identity: &Identity,
    filename: Option<&str>,
    limits: &Limits,
) -> Result<Report> {
    let temporary = tempfile::tempdir()?;
    let path = temporary.path().join("artifact.tgz");
    let mut archive = tempfile::NamedTempFile::new_in(temporary.path())?;
    archive.write_all(bytes)?;
    archive.persist(&path).map_err(|e| e.error)?;
    let output = tempfile::NamedTempFile::new_in(temporary.path())?;
    let mut child = Command::new(std::env::current_exe()?)
        .arg("__inspect-worker")
        .arg(&path)
        .arg("--identity")
        .arg(serde_json::to_string(identity)?)
        .arg("--limits")
        .arg(serde_json::to_string(limits)?)
        .args(
            filename
                .map(|name| ["--filename", name])
                .into_iter()
                .flatten(),
        )
        .env_clear()
        .stdin(Stdio::null())
        .stdout(output.reopen()?)
        .stderr(Stdio::null())
        .spawn()
        .context("cannot start isolated parser worker")?;
    let started = Instant::now();
    let pid = sysinfo::Pid::from_u32(child.id());
    let mut system = sysinfo::System::new();
    let mut missing_since: Option<Instant> = None;
    // Poll with backoff: most inspections finish in a few
    // milliseconds, so a fixed 50 ms sleep would tax every artifact
    // (and every distribution in a large selection) with ~50 ms.
    // The deadline/memory checks still run on every iteration and
    // the interval caps at the previous 50 ms.
    let mut poll = Duration::from_millis(1);
    let status = loop {
        system.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&[pid]),
            true,
            sysinfo::ProcessRefreshKind::nothing().with_memory(),
        );
        let result = child.try_wait();
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(status) = result? {
            break status;
        }
        let memory = system.process(pid).map(|p| p.memory());
        // A missing sample is not by itself a budget breach: on
        // macOS sysinfo enumerates every PID and a refresh can
        // transiently miss a just-spawned worker (or fail outright
        // when the process count grows mid-enumeration), which used
        // to kill healthy workers and false-block benign wheels.
        // Tolerate missing samples only briefly; persistent
        // unavailability still fails closed, and the deadline and
        // any present over-limit sample kill immediately.
        match memory {
            Some(_) => missing_since = None,
            None => {
                missing_since.get_or_insert_with(Instant::now);
            }
        }
        if budget_exceeded(
            started.elapsed(),
            Duration::from_secs(limits.worker_seconds),
            memory,
            limits.worker_memory_bytes,
            missing_since.map(|since| since.elapsed()),
        ) {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("worker resource limit exceeded or unavailable");
        }
        std::thread::sleep(poll);
        poll = (poll * 2).min(Duration::from_millis(50));
    };
    anyhow::ensure!(status.success(), "inspection worker failed");
    let bytes = read_bounded(output.path(), 16 << 20)?;
    let report: Report = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(
        report.schema == 1
            && report.limits == *limits
            && report.artifact_sha256
                == zoli_intel::feed::sha256(&read_bounded(&path, limits.max_artifact_bytes)?)
            && report.identity.name == identity.name
            && report.identity.version == identity.version
            && report.identity.registry == identity.registry
            && report.identity.ecosystem == identity.ecosystem,
        "worker report identity mismatch"
    );
    Ok(report)
}

/// How long memory monitoring may stay unavailable before the worker
/// is killed fail-closed. Long enough to ride out transient
/// process-enumeration misses (observed on macOS runners), short
/// enough that an unmonitored worker cannot run away: the overall
/// deadline still applies throughout.
const MISSING_SAMPLE_GRACE: Duration = Duration::from_secs(2);

fn budget_exceeded(
    elapsed: Duration,
    deadline: Duration,
    memory: Option<u64>,
    memory_limit: u64,
    missing_for: Option<Duration>,
) -> bool {
    elapsed > deadline
        || memory.is_some_and(|m| m > memory_limit)
        || missing_for.is_some_and(|missing| missing > MISSING_SAMPLE_GRACE)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEADLINE: Duration = Duration::from_secs(120);
    const LIMIT: u64 = 512 << 20;

    #[test]
    fn transient_missing_sample_does_not_kill_worker() {
        // Regression: macOS sysinfo can miss a just-spawned worker
        // for a poll or two; that must not false-block the wheel.
        assert!(!budget_exceeded(
            Duration::from_millis(5),
            DEADLINE,
            None,
            LIMIT,
            Some(Duration::from_millis(5)),
        ));
        assert!(!budget_exceeded(
            Duration::from_secs(1),
            DEADLINE,
            None,
            LIMIT,
            Some(MISSING_SAMPLE_GRACE),
        ));
    }

    #[test]
    fn persistent_missing_sample_fails_closed() {
        assert!(budget_exceeded(
            Duration::from_secs(3),
            DEADLINE,
            None,
            LIMIT,
            Some(MISSING_SAMPLE_GRACE + Duration::from_millis(1)),
        ));
    }

    #[test]
    fn over_limit_and_deadline_kill_immediately() {
        assert!(budget_exceeded(
            Duration::from_millis(5),
            DEADLINE,
            Some(LIMIT + 1),
            LIMIT,
            None,
        ));
        assert!(budget_exceeded(
            DEADLINE + Duration::from_millis(1),
            DEADLINE,
            Some(1),
            LIMIT,
            None,
        ));
        assert!(!budget_exceeded(
            Duration::from_millis(5),
            DEADLINE,
            Some(LIMIT),
            LIMIT,
            None,
        ));
    }
}
