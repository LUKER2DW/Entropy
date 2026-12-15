//! Windows-only requests from the separately launched backup tool. No vault session.
use anyhow::{Result, ensure};
use std::{os::windows::ffi::OsStrExt, path::Path};
use windows::{
    Win32::{
        System::{Com::*, Variant::VARIANT},
        UI::Shell::*,
    },
    core::Interface,
};

fn wide(path: &Path) -> Result<Vec<u16>> {
    let mut text: Vec<_> = path.as_os_str().encode_wide().collect();
    ensure!(!text.contains(&0), "invalid path");
    text.push(0);
    Ok(text)
}

/// Protect a newly created empty recovery directory before writing any plaintext.
/// The inheritable ACL also covers child files created by the backup engine.
pub fn protect_recovery(path: &Path) -> Result<()> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SetFileSecurityW,
        },
        Storage::FileSystem::GetVolumeInformationW,
    };
    ensure!(
        path.is_absolute()
            && path.is_dir()
            && !crate::files::is_link(&std::fs::symlink_metadata(path)?),
        "invalid directory"
    );
    let name = wide(path)?;
    let root = wide(
        path.ancestors()
            .last()
            .ok_or_else(|| anyhow::anyhow!("missing volume"))?,
    )?;
    let mut flags = 0;
    let null = std::ptr::null_mut();
    // SAFETY: root is NUL terminated, flags is writable and all optional buffers are null.
    #[allow(unsafe_code)]
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            null,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut flags,
            null,
            0,
        )
    };
    ensure!(
        ok != 0 && flags & 8 != 0,
        "recovery requires persistent ACLs"
    );
    let sid = crate::browser_link::user_sid()?;
    let policy: Vec<u16> = format!("D:P(A;OICI;FA;;;{sid})")
        .encode_utf16()
        .chain([0])
        .collect();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: terminated policy; the OS writes one LocalAlloc pointer, released below.
    #[allow(unsafe_code)]
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            policy.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    ensure!(ok != 0, "cannot build recovery policy");
    // SAFETY: the path and the converted descriptor are alive until the call returns.
    #[allow(unsafe_code)]
    let ok = unsafe {
        let ok = SetFileSecurityW(
            name.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor,
        );
        LocalFree(descriptor);
        ok
    };
    ensure!(ok != 0, "cannot protect recovery");
    Ok(())
}

/// Whether this process runs as administrator (an elevated token): what lets the backup
/// read protected folders and, through Windows' shadow copy, files in use.
pub fn is_elevated() -> bool {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    let mut token: HANDLE = std::ptr::null_mut();
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut size = 0u32;
    // SAFETY: the pseudo handle of this process needs no closing; the token handle written
    // here is closed once; the buffer is a TOKEN_ELEVATION of the size given.
    #[allow(unsafe_code)]
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elevation).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Starts this program again as administrator with `args` (Windows asks the person first).
/// `Ok(false)`: they said no. Arguments are quoted whole; one with a quote is refused.
pub fn relaunch_elevated(args: &[&std::ffi::OsStr]) -> Result<bool> {
    use windows_sys::Win32::{
        Foundation::{ERROR_CANCELLED, GetLastError},
        UI::Shell::{SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW},
    };
    let exe = wide(&std::env::current_exe()?)?;
    let mut line = Vec::new();
    for arg in args {
        let text: Vec<u16> = arg.encode_wide().collect();
        ensure!(
            !text.contains(&0) && !text.contains(&(b'"' as u16)),
            "invalid argument"
        );
        if !line.is_empty() {
            line.push(b' ' as u16);
        }
        line.push(b'"' as u16);
        line.extend(text);
        line.push(b'"' as u16);
    }
    line.push(0);
    let info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOASYNC,
        lpVerb: windows_sys::core::w!("runas"),
        lpFile: exe.as_ptr(),
        lpParameters: line.as_ptr(),
        nShow: 1,
        ..Default::default()
    };
    let mut info = info;
    // SAFETY: both buffers are NUL terminated and outlive the synchronous call; no process
    // handle is asked for, so none is left to close.
    #[allow(unsafe_code)]
    let started = unsafe { ShellExecuteExW(&mut info) != 0 };
    if started {
        return Ok(true);
    }
    // SAFETY: reads this thread's last error, right after the failed call.
    #[allow(unsafe_code)]
    let error = unsafe { GetLastError() };
    ensure!(
        error == ERROR_CANCELLED,
        "cannot start as administrator ({error})"
    );
    Ok(false)
}

/// Run one already reviewed, staged setup. Let Windows handle its requested
/// elevation. No command interpreter, extra arguments or inherited working directory.
pub fn run_setup(path: &Path) -> Result<bool> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, WAIT_OBJECT_0},
        System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject},
        UI::Shell::{
            SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
        },
    };
    ensure!(
        path.is_absolute()
            && path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
            && std::fs::symlink_metadata(path)?.is_file(),
        "invalid setup"
    );
    let file = wide(path)?;
    let cwd = wide(
        path.parent()
            .ok_or_else(|| anyhow::anyhow!("missing folder"))?,
    )?;
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: windows_sys::core::w!("open"),
        lpFile: file.as_ptr(),
        lpDirectory: cwd.as_ptr(),
        nShow: 1,
        ..Default::default()
    };
    // SAFETY: this worker owns its apartment, both path buffers stay live through the
    // synchronous call and a returned process handle is waited on and closed exactly once.
    #[allow(unsafe_code)]
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        let launched = ShellExecuteExW(&mut info) != 0;
        CoUninitialize();
        ensure!(launched && !info.hProcess.is_null(), "cannot start setup");
        let mut code = 1;
        let completed = WaitForSingleObject(info.hProcess, INFINITE) == WAIT_OBJECT_0
            && GetExitCodeProcess(info.hProcess, &mut code) != 0;
        CloseHandle(info.hProcess);
        Ok(completed && code == 0)
    }
}

/// Display labels in the Apps virtual folder include packaged Start apps whose
/// uninstall metadata is not in the classic registry view.
pub fn application_names() -> Result<Vec<String>> {
    // SAFETY: initialized and released on the same backup worker thread.
    #[allow(unsafe_code)]
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
    }
    let result = (|| -> Result<Vec<String>> {
        let mut names = Vec::new();
        // SAFETY: the requested shell interfaces are typed, Next writes one owned
        // interface at a time, and the allocated display name is released once.
        #[allow(unsafe_code)]
        unsafe {
            let folder: IShellItem =
                SHGetKnownFolderItem(&FOLDERID_AppsFolder, KF_FLAG_DEFAULT, None)?;
            let items: IEnumShellItems = folder.BindToHandler(None, &BHID_EnumItems)?;
            for _ in 0..50_000 {
                let mut slot = [None];
                items.Next(&mut slot, None)?;
                let [Some(item)] = slot else { break };
                if let Ok(name) = item.GetDisplayName(SIGDN_NORMALDISPLAY) {
                    let text = name.to_string();
                    CoTaskMemFree(Some(name.0.cast()));
                    if let Ok(name) = text {
                        names.push(name)
                    }
                }
            }
        }
        Ok(names)
    })();
    // SAFETY: balances the successful initialization after all shell objects dropped.
    #[allow(unsafe_code)]
    unsafe {
        CoUninitialize();
    }
    result
}

/// Capture only the desktop's public display names and coordinates. Never store
/// Explorer's live item pointers or use a backup-supplied item ID.
pub fn icon_positions() -> Result<Vec<u8>> {
    let mut positions = std::collections::BTreeMap::new();
    // SAFETY: called on a dedicated worker. A successful initialization is balanced
    // below after all local COM objects have been dropped, including on errors.
    #[allow(unsafe_code)]
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
    }
    // SAFETY: the shell supplies the view, PIDLs and terminated names. Each pointer
    // is used only within this iteration and freed once with the shell's allocator.
    let result = (|| -> Result<()> {
        // SAFETY: the view and PIDLs belong to this thread's live shell objects.
        #[allow(unsafe_code)]
        unsafe {
            let shell: IShellWindows = CoCreateInstance(&ShellWindows, None, CLSCTX_LOCAL_SERVER)?;
            let desktop = shell.FindWindowSW(
                &VARIANT::from(0i32),
                &VARIANT::default(),
                SWC_DESKTOP,
                &mut 0,
                SWFO_NEEDDISPATCH,
            )?;
            let services: IServiceProvider = desktop.cast()?;
            let browser: IShellBrowser = services.QueryService(&SID_STopLevelBrowser)?;
            let view: IFolderView = browser.QueryActiveShellView()?.cast()?;
            let count = view.ItemCount(SVGIO_ALLVIEW)?;
            ensure!((1..=50000).contains(&count), "invalid icon count");
            for i in 0..count {
                let pidl = view.Item(i)?;
                ensure!(!pidl.is_null(), "missing desktop item");
                let pt = view.GetItemPosition(pidl);
                let label = SHGetNameFromIDList(pidl, SIGDN_NORMALDISPLAY);
                CoTaskMemFree(Some(pidl.cast()));
                let label = label?;
                let text = label.to_string();
                CoTaskMemFree(Some(label.0.cast()));
                let pt = pt?;
                positions
                    .entry(text?)
                    .or_insert_with(Vec::new)
                    .push([pt.x, pt.y]);
            }
            Ok(())
        }
    })();
    // SAFETY: the matching initialization succeeded on this thread.
    #[allow(unsafe_code)]
    unsafe {
        CoUninitialize();
    }
    result?;
    Ok(serde_json::to_vec_pretty(&positions)?)
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "requires an interactive Windows shell, reads coordinates only"]
    fn read_layout() {
        let data = super::icon_positions().unwrap();
        assert!(
            serde_json::from_slice::<serde_json::Value>(&data)
                .unwrap()
                .is_object()
        );
    }
}
