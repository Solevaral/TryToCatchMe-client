use std::io;
use std::process::{Child, Command};

pub(super) struct ManagedChild {
    pub(super) process: Child,
    #[cfg(windows)]
    _job: std::os::windows::io::OwnedHandle,
}

impl ManagedChild {
    pub(super) fn spawn(command: &mut Command) -> io::Result<Self> {
        #[cfg(windows)]
        let job = windows::kill_on_close_job()?;
        let process = command.spawn()?;
        #[cfg(windows)]
        let process = windows::assign_to_job(&job, process)?;
        Ok(Self {
            process,
            #[cfg(windows)]
            _job: job,
        })
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    pub(super) fn kill_on_close_job() -> io::Result<OwnedHandle> {
        // Anonymous and non-inheritable: only TTCM owns the handle, even on forced exit.
        let raw_job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if raw_job.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = unsafe { OwnedHandle::from_raw_handle(raw_job) };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&limits) as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    pub(super) fn assign_to_job(job: &OwnedHandle, mut process: Child) -> io::Result<Child> {
        let ok = unsafe { AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) };
        if ok == 0 {
            let error = io::Error::last_os_error();
            let _ = process.kill();
            let _ = process.wait();
            return Err(error);
        }
        Ok(process)
    }

    #[cfg(test)]
    #[test]
    fn closing_job_terminates_child() {
        use std::process::Stdio;
        use std::time::{Duration, Instant};

        let job = kill_on_close_job().unwrap();
        let mut command = Command::new("cmd.exe");
        command.args(["/D", "/C", "pause"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        crate::core::no_window(&mut command);
        let mut process = assign_to_job(&job, command.spawn().unwrap()).unwrap();
        assert!(process.try_wait().unwrap().is_none());
        drop(job);

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if process.try_wait().unwrap().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = process.kill();
        let _ = process.wait();
        panic!("Windows left the child running after its job was closed");
    }
}
