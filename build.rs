use std::{env, fs, path::PathBuf, process::Command};

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(status) = Command::new("rc.exe").arg("/?").output()
        && !status.stdout.is_empty()
    {
        return Some(PathBuf::from("rc.exe"));
    }
    let kits = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut versions: Vec<PathBuf> = fs::read_dir(kits)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path().join("x64").join("rc.exe")))
        .filter(|p| p.is_file())
        .collect();
    versions.sort();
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
    let ico_abs = fs::canonicalize(&ico).unwrap_or(ico);
    let ico_escaped = ico_abs
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('\\', "/");

    fs::write(&rc_path, format!("1 ICON \"{ico_escaped}\"\n")).expect("write hotsoul.rc");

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
            .args(["-O", "coff", "-i"])
            .arg(&rc_path)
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
            .args(["/nologo", "/fo"])
            .arg(&res_path)
            .arg(&rc_path)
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
