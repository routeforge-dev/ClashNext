use std::{
    fs,
    path::Path,
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant, SystemTime},
};

// On Windows DirEntry::metadata comes from directory enumeration. Opening
// active-slot on every poll can race the updater's atomic replacement.
fn marker_time(state: &Path) -> SystemTime {
    fs::read_dir(state)
        .unwrap()
        .map(Result::unwrap)
        .find(|entry| entry.file_name() == "active-slot")
        .expect("active-slot disappeared during atomic replacement")
        .metadata()
        .unwrap()
        .modified()
        .unwrap()
}

pub(super) struct Activation(Option<Child>);

impl Activation {
    pub(super) fn start(mut cmd: Command, state: &Path, next: &[u8], timeout: Duration) -> Self {
        let marker = state.join("active-slot");
        let old = fs::read(&marker).unwrap();
        assert_ne!(old, next);
        // Give the old fixture a distinct timestamp even on coarse filesystems.
        fs::OpenOptions::new()
            .write(true)
            .open(&marker)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
        let before = marker_time(state);
        let mut update = Self(Some(cmd.stderr(Stdio::piped()).spawn().unwrap()));
        let deadline = Instant::now() + timeout;
        loop {
            if update.0.as_mut().unwrap().try_wait().unwrap().is_some() {
                let out = update.wait();
                let stderr = String::from_utf8_lossy(&out.stderr);
                let root = state.parent().unwrap().to_string_lossy();
                panic!(
                    "updater exited before activation ({}): {}",
                    out.status,
                    stderr.trim().replace(root.as_ref(), "<fixture>")
                );
            }
            assert!(Instant::now() < deadline, "no slot replacement within {timeout:?}");
            if marker_time(state) != before {
                assert_eq!(fs::read(&marker).unwrap(), next);
                assert_eq!(fs::read(state.join("pending-previous-slot")).unwrap(), old);
                return update;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    pub(super) fn wait(mut self) -> Output {
        self.0.take().unwrap().wait_with_output().unwrap()
    }
}

impl Drop for Activation {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
