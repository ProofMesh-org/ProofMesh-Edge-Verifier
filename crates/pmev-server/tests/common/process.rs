use super::{Vars, SECRETS};
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// Only the opt-in real Lean chains may replace the server under test.
/// Pair this with PMEV_TEST_WORKER to exercise both rolling-upgrade orders.
pub fn real_server_binary() -> std::path::PathBuf {
    std::env::var_os("PMEV_TEST_SERVER")
        .map_or_else(|| env!("CARGO_BIN_EXE_pmev-server").into(), Into::into)
}

/// A child process whose log is read all the time, so that it never blocks on it.
/// Killed when dropped.
pub struct Process {
    pub child: Child,
    log: Arc<Mutex<String>>,
    reader: Option<JoinHandle<()>>,
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Process {
    pub fn server(vars: &Vars) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pmev-server"));
        command.envs(vars);
        Self::spawn(command)
    }

    pub fn spawn(mut command: Command) -> Self {
        let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
        let lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let log = Arc::new(Mutex::new(String::new()));
        let sink = log.clone();
        let reader = std::thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                *sink.lock().unwrap() += &(line + "\n");
            }
        });
        Self {
            child,
            log,
            reader: Some(reader),
        }
    }

    pub fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    /// Address of a listener, from the log.
    pub fn address(&self, listener: &str) -> SocketAddr {
        let name = format!("listener=\"{listener}\"");
        for _ in 0..1_500 {
            let ended = self.reader.as_ref().unwrap().is_finished();
            let log = self.log();
            if let Some(line) = log.lines().find(|line| line.contains(&name)) {
                let address = line.split("address=").nth(1).unwrap();
                return address.trim().parse().unwrap();
            }
            assert!(!ended, "exited: {log}");
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("no listener {listener}: {}", self.log());
    }

    /// The whole log of a process that has ended.
    pub fn rest(&mut self) -> String {
        self.reader.take().unwrap().join().unwrap();
        let log = self.log();
        assert!(SECRETS.iter().all(|secret| !log.contains(secret)));
        log
    }
}
