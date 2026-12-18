//! Storage commands (`zfs`, `mount.nfs`, `umount`) go through a
//! [`CommandRunner`], so the backends can be tested without them.
//!
//! Arguments are always an argument vector, never a shell line, and never
//! carry secrets: they end up in the process list.

use std::future::Future;
use std::pin::Pin;
use std::process::Stdio;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, thiserror::Error)]
pub enum CommandError {
    #[error("cannot run {program}: {error}")]
    Spawn {
        program: String,
        error: std::io::Error,
    },
    #[error("{command} failed: {stderr}")]
    Failed { command: String, stderr: String },
}

impl CommandError {
    /// What the command printed on stderr (empty if it did not run).
    pub fn stderr(&self) -> &str {
        match self {
            CommandError::Failed { stderr, .. } => stderr,
            CommandError::Spawn { .. } => "",
        }
    }
}

/// A running command whose stdout is read as a stream.
pub struct PipedRead {
    pub stdout: Pin<Box<dyn AsyncRead + Send>>,
    /// Resolves once the command exited (dropping it kills the command).
    pub done: BoxFuture<'static, Result<(), CommandError>>,
}

/// A running command whose stdin is written as a stream. Drop `stdin`
/// before awaiting `done`.
pub struct PipedWrite {
    pub stdin: Pin<Box<dyn AsyncWrite + Send>>,
    /// Resolves once the command exited (dropping it kills the command).
    pub done: BoxFuture<'static, Result<(), CommandError>>,
}

pub trait CommandRunner: Send + Sync {
    /// Run `program` to completion; its stdout on success.
    fn run<'a>(
        &'a self,
        program: &'a str,
        args: &'a [String],
    ) -> BoxFuture<'a, Result<String, CommandError>>;

    /// Start `program` with its stdout piped to the caller.
    fn spawn_reader(&self, program: &str, args: &[String]) -> Result<PipedRead, CommandError>;

    /// Start `program` with its stdin piped from the caller.
    fn spawn_writer(&self, program: &str, args: &[String]) -> Result<PipedWrite, CommandError>;
}

fn command_line(program: &str, args: &[String]) -> String {
    std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Runs commands on this host.
pub struct SystemRunner;

impl SystemRunner {
    fn command(program: &str, args: &[String]) -> tokio::process::Command {
        let mut command = tokio::process::Command::new(program);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command
    }

    fn spawn(
        mut command: tokio::process::Command,
        program: &str,
    ) -> Result<(tokio::process::Child, BoxFuture<'static, String>), CommandError> {
        let mut child = command.spawn().map_err(|error| CommandError::Spawn {
            program: program.to_string(),
            error,
        })?;
        // Read stderr from the start, so a chatty command never blocks on
        // a full pipe while its stream is in flight.
        let mut stderr = child.stderr.take();
        let collected = tokio::spawn(async move {
            let mut out = Vec::new();
            if let Some(stderr) = stderr.as_mut() {
                let _ = stderr.take(64 * 1024).read_to_end(&mut out).await;
            }
            String::from_utf8_lossy(&out).trim().to_string()
        });
        Ok((
            child,
            Box::pin(async move { collected.await.unwrap_or_default() }),
        ))
    }

    fn wait(
        mut child: tokio::process::Child,
        stderr: BoxFuture<'static, String>,
        command: String,
    ) -> BoxFuture<'static, Result<(), CommandError>> {
        Box::pin(async move {
            let status = child.wait().await;
            let stderr = stderr.await;
            match status {
                Ok(status) if status.success() => Ok(()),
                Ok(status) => Err(CommandError::Failed {
                    command,
                    stderr: if stderr.is_empty() {
                        status.to_string()
                    } else {
                        stderr
                    },
                }),
                Err(e) => Err(CommandError::Failed {
                    command,
                    stderr: e.to_string(),
                }),
            }
        })
    }
}

impl CommandRunner for SystemRunner {
    fn run<'a>(
        &'a self,
        program: &'a str,
        args: &'a [String],
    ) -> BoxFuture<'a, Result<String, CommandError>> {
        Box::pin(async move {
            let output = Self::command(program, args)
                .stdout(Stdio::piped())
                .output()
                .await
                .map_err(|error| CommandError::Spawn {
                    program: program.to_string(),
                    error,
                })?;
            if output.status.success() {
                Ok(String::from_utf8_lossy(&output.stdout).into_owned())
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                Err(CommandError::Failed {
                    command: command_line(program, args),
                    stderr: if stderr.is_empty() {
                        output.status.to_string()
                    } else {
                        stderr
                    },
                })
            }
        })
    }

    fn spawn_reader(&self, program: &str, args: &[String]) -> Result<PipedRead, CommandError> {
        let mut command = Self::command(program, args);
        command.stdout(Stdio::piped());
        let (mut child, stderr) = Self::spawn(command, program)?;
        let stdout = child.stdout.take().expect("piped stdout");
        Ok(PipedRead {
            stdout: Box::pin(stdout),
            done: Self::wait(child, stderr, command_line(program, args)),
        })
    }

    fn spawn_writer(&self, program: &str, args: &[String]) -> Result<PipedWrite, CommandError> {
        let mut command = Self::command(program, args);
        command.stdin(Stdio::piped());
        let (mut child, stderr) = Self::spawn(command, program)?;
        let stdin = child.stdin.take().expect("piped stdin");
        Ok(PipedWrite {
            stdin: Box::pin(stdin),
            done: Self::wait(child, stderr, command_line(program, args)),
        })
    }
}

#[cfg(test)]
pub mod mock {
    //! A scripted runner: answers each command line from a handler and
    //! records what ran (and what was streamed into it).

    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    type Handler = Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>;

    pub struct MockRunner {
        handler: Handler,
        calls: Mutex<Vec<String>>,
        written: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    }

    impl MockRunner {
        /// `handler` gets the command line (program and arguments joined
        /// by spaces) and returns its stdout, or its stderr as an error.
        /// For a reader, the stdout is the stream.
        pub fn new(
            handler: impl Fn(&str) -> Result<String, String> + Send + Sync + 'static,
        ) -> Self {
            Self {
                handler: Box::new(handler),
                calls: Mutex::new(Vec::new()),
                written: Arc::new(Mutex::new(HashMap::new())),
            }
        }

        /// Every command line run so far.
        pub fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }

        /// What was streamed into the command line `command`.
        pub fn written(&self, command: &str) -> Option<Vec<u8>> {
            self.written.lock().unwrap().get(command).cloned()
        }

        fn answer(&self, program: &str, args: &[String]) -> (String, Result<String, String>) {
            let line = command_line(program, args);
            self.calls.lock().unwrap().push(line.clone());
            let result = (self.handler)(&line);
            (line, result)
        }
    }

    impl CommandRunner for MockRunner {
        fn run<'a>(
            &'a self,
            program: &'a str,
            args: &'a [String],
        ) -> BoxFuture<'a, Result<String, CommandError>> {
            let (command, result) = self.answer(program, args);
            Box::pin(
                async move { result.map_err(|stderr| CommandError::Failed { command, stderr }) },
            )
        }

        fn spawn_reader(&self, program: &str, args: &[String]) -> Result<PipedRead, CommandError> {
            let (command, result) = self.answer(program, args);
            let (stream, done) = match result {
                Ok(out) => (out.into_bytes(), Ok(())),
                Err(stderr) => (Vec::new(), Err(CommandError::Failed { command, stderr })),
            };
            Ok(PipedRead {
                stdout: Box::pin(std::io::Cursor::new(stream)),
                done: Box::pin(async move { done }),
            })
        }

        fn spawn_writer(&self, program: &str, args: &[String]) -> Result<PipedWrite, CommandError> {
            let (command, result) = self.answer(program, args);
            let (stdin, mut reader) = tokio::io::duplex(64 * 1024);
            let written = self.written.clone();
            let key = command.clone();
            let collect = tokio::spawn(async move {
                let mut out = Vec::new();
                let _ = reader.read_to_end(&mut out).await;
                written.lock().unwrap().insert(key, out);
            });
            Ok(PipedWrite {
                stdin: Box::pin(stdin),
                done: Box::pin(async move {
                    let _ = collect.await;
                    result
                        .map(|_| ())
                        .map_err(|stderr| CommandError::Failed { command, stderr })
                }),
            })
        }
    }
}
