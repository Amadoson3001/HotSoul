use std::{env, fs, path::PathBuf, process::Command};

fn kit_version_key(path: &std::path::Path) -> Vec<u32> {
    path.parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .map(|s| s.split('.').filter_map(|p| p.parse::<u32>().ok()).collect())
        .unwrap_or_default()
}

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(output) = Command::new("rc.exe").arg("/?").output()
        && (output.status.success() || !output.stdout.is_empty() || !output.stderr.is_empty())
    {
        return Some(PathBuf::from("rc.exe"));
    }
    let kits = env::var_os("WindowsSdkDir")
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("ProgramFiles(x86)")
                .or_else(|| env::var_os("ProgramFiles"))
                .map(|root| PathBuf::from(root).join(r"Windows Kits\10"))
        })?
        .join("bin");
    let arch = match env::consts::ARCH {
        "aarch64" => "arm64",
        "x86" => "x86",
        _ => "x64",
    };
    let mut versions: Vec<PathBuf> = fs::read_dir(kits)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path().join(arch).join("rc.exe")))
        .filter(|p| p.is_file())
        .collect();
    versions.sort_by_key(|p| kit_version_key(p));
    versions.pop()
}

fn main() {
    println!("cargo:rerun-if-changed=assets/hotsoul.ico");
    println!("cargo:rerun-if-changed=build.rs");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let ico = PathBuf::from("assets").join("hotsoul.ico");
    if !ico.is_file() {
        println!("cargo:warning=assets/hotsoul.ico not found; skipping Windows icon embedding");
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let rc_path = out_dir.join("hotsoul.rc");
    // Keep paths in the resource script ASCII even in a Unicode checkout.
    fs::copy(ico, out_dir.join("hotsoul.ico")).expect("stage icon");
    fs::write(&rc_path, "1 ICON \"hotsoul.ico\"\n").expect("write hotsoul.rc");

    let link_path = if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") {
        // GNU ld needs a COFF object; compile hotsoul.rc directly with windres.exe.
        let has_windres = Command::new("windres.exe")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if !has_windres {
            println!("cargo:warning=windres.exe not found; skipping Windows icon embedding");
            return;
        }
        let object = out_dir.join("hotsoul.o");
        let status = Command::new("windres.exe")
            .current_dir(&out_dir)
            .args(["-O", "coff", "-i", "hotsoul.rc"])
            .arg("-o")
            .arg(&object)
            .status()
            .expect("run windres.exe");
        assert!(status.success(), "windres.exe failed with status {status}");
        object
    } else {
        let Some(rc_exe) = find_rc_exe() else {
            println!("cargo:warning=rc.exe not found; skipping Windows icon embedding");
            return;
        };
        let res_path = out_dir.join("hotsoul.res");
        let status = Command::new(&rc_exe)
            .current_dir(&out_dir)
            .args(["/nologo", "/fo", "hotsoul.res", "hotsoul.rc"])
            .status()
            .expect("run rc.exe");
        assert!(status.success(), "rc.exe failed with status {status}");
        res_path
    };
    println!(
        "cargo:rustc-link-arg-bin=HotSoul={}",
        link_path.to_string_lossy()
    );
}
