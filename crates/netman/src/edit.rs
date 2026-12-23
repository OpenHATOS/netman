use crate::client::{Result, call};
use netman_core::{
    error::Error,
    paths::{create_private_dir, write_private_file},
    protocol::{Admin, Body, WireRequest},
};
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use serde_json::Value;
use std::{
    fs::{self, File},
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use tokio::signal::unix::{SignalKind, signal};

const EDIT_PREFIX: &str = "netman-edit-";

fn local_error() -> Error {
    Error::Storage("local configuration edit failed".into())
}

fn open_dir(path: &Path) -> Result<File> {
    Ok(open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| local_error())?
    .into())
}

fn edit_dir(runtime: &Path) -> Result<(tempfile::TempDir, File)> {
    create_private_dir(runtime)?;
    // Serialize directory creation and stale cleanup. Active edits retain
    // their own directory lock while the editor or retry prompt runs.
    let parent = open_dir(runtime)?;
    flock(&parent, FlockOperation::LockExclusive).map_err(|_| local_error())?;
    for entry in fs::read_dir(runtime).map_err(|_| local_error())? {
        let entry = entry.map_err(|_| local_error())?;
        if !entry.file_name().to_string_lossy().starts_with(EDIT_PREFIX) {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.is_dir() || metadata.uid() != rustix::process::getuid().as_raw() {
            continue;
        }
        let Ok(directory) = open_dir(&path) else {
            continue;
        };
        if flock(&directory, FlockOperation::NonBlockingLockExclusive).is_ok() {
            fs::remove_dir_all(&path).map_err(|_| local_error())?;
        }
    }
    let dir = tempfile::Builder::new()
        .prefix(EDIT_PREFIX)
        .tempdir_in(runtime)
        .map_err(|_| local_error())?;
    create_private_dir(dir.path())?;
    let lock = open_dir(dir.path())?;
    flock(&lock, FlockOperation::LockExclusive).map_err(|_| local_error())?;
    Ok((dir, lock))
}

async fn run_editor(program: &str, args: &[String], file: &Path) -> Result<()> {
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| local_error())?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|_| local_error())?;
    let mut hangup = signal(SignalKind::hangup()).map_err(|_| local_error())?;
    let mut child = tokio::process::Command::new(program)
        .args(args)
        .arg(file)
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| Error::Config("cannot start editor".into()))?;
    let status = tokio::select! {
        biased;
        _ = interrupt.recv() => None,
        _ = terminate.recv() => None,
        _ = hangup.recv() => None,
        status = child.wait() => Some(status.map_err(|_| local_error())?),
    };
    if let Some(status) = status {
        if status.success() {
            return Ok(());
        }
        return Err(Error::Config("editor failed".into()).into());
    }
    if let Some(pid) = child
        .id()
        .and_then(|id| rustix::process::Pid::from_raw(i32::try_from(id).ok()?))
    {
        // The editor may need to restore the terminal before exiting.
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
    }
    match tokio::time::timeout(std::time::Duration::from_secs(2), child.wait()).await {
        Ok(status) => {
            status.map_err(|_| local_error())?;
        }
        Err(_) => child.kill().await.map_err(|_| local_error())?,
    }
    Err(Error::Config("editor interrupted".into()).into())
}

async fn retry_prompt(mut tty: File) -> Result<bool> {
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| local_error())?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|_| local_error())?;
    let mut hangup = signal(SignalKind::hangup()).map_err(|_| local_error())?;
    write!(tty, "Edit again? [y/N] ").map_err(|_| local_error())?;
    let mut answer = Vec::new();
    let read = async {
        loop {
            let mut bytes = [0; 256];
            match tty.read(&mut bytes) {
                Ok(count) => {
                    answer.extend_from_slice(&bytes[..count]);
                    if count == 0 || answer.contains(&b'\n') {
                        return Ok::<_, io::Error>(
                            String::from_utf8_lossy(&answer)
                                .trim()
                                .eq_ignore_ascii_case("y"),
                        );
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    };
    tokio::select! {
        biased;
        _ = interrupt.recv() => Err(Error::Config("editor interrupted".into()).into()),
        _ = terminate.recv() => Err(Error::Config("editor interrupted".into()).into()),
        _ = hangup.recv() => Err(Error::Config("editor interrupted".into()).into()),
        result = read => Ok(result.map_err(|_| local_error())?),
    }
}

pub async fn edit(
    socket: &Path,
    mut req: WireRequest,
    runtime: &Path,
    json_output: bool,
) -> Result<Value> {
    let editor = std::env::var("EDITOR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| Error::Config("set EDITOR before editing configuration".into()))?;
    let words = shell_words::split(&editor).map_err(|_| Error::Config("invalid EDITOR".into()))?;
    let (program, args) = words
        .split_first()
        .ok_or_else(|| Error::Config("set EDITOR before editing configuration".into()))?;
    let (dir, _lock) = edit_dir(runtime)?;
    let old = call(socket, &req).await?;
    let file = dir.path().join("config.toml");
    write_private_file(
        &file,
        old.as_str()
            .ok_or_else(|| Error::Storage("invalid configuration response".into()))?,
    )?;
    loop {
        run_editor(program, args, &file).await?;
        let text = fs::read_to_string(&file).map_err(|_| local_error())?;
        req.body = Body::Admin(Admin::ConfigSet { text });
        match call(socket, &req).await {
            Err(mut error)
                if error.code == "config"
                    && error.details["config_rejected"] == true
                    && io::stdin().is_terminal() =>
            {
                let Ok(tty) = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(OFlags::NONBLOCK.bits().cast_signed())
                    .open("/dev/tty")
                else {
                    return Err(error);
                };
                crate::output::error(&error, json_output);
                error.reported = true;
                if !retry_prompt(tty).await? {
                    return Err(error);
                }
            }
            other => return other,
        }
    }
}
