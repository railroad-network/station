use std::fs;
use std::path::Path;
use std::process::Command;

fn main() {
    // Relative to the package Cargo runs this in. A path fixed at compile time
    // would follow a copy of this compiled script to the checkout it came from.
    let root = Path::new("../..");
    let sources = sources(root);
    for source in &sources {
        println!("cargo:rerun-if-changed={}", root.join(source).display());
    }
    // Two checkouts sharing a target directory share this script's output, and
    // only a path that differs between them tells Cargo to run it again.
    if let Ok(package) = std::env::var("CARGO_MANIFEST_DIR") {
        println!("cargo:rerun-if-changed={package}/Cargo.toml");
    }
    let built_from = built_from(root, &sources).unwrap_or_else(|| "commit unknown".into());
    println!("cargo:rustc-env=RRN_BUILT_FROM={built_from}");
}

/// A change to anything listed reruns this script, which recompiles the package.
fn sources(root: &Path) -> Vec<String> {
    // Listed even when missing, so a deletion counts as modified. Cargo reruns
    // this script on every build while one is.
    let mut sources: Vec<String> = ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml"]
        .map(String::from)
        .into();
    let names = |dir: &str| {
        fs::read_dir(root.join(dir))
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .collect::<Vec<_>>()
    };
    for package in names("crates") {
        let linked = match package.as_str() {
            "rrn-mobile-ffi" => false,
            "rrn-cli" => env!("CARGO_PKG_NAME") == "rrn-cli",
            _ => true,
        };
        if !linked {
            continue;
        }
        for name in names(&format!("crates/{package}")) {
            if name != "tests" && name != "examples" {
                sources.push(format!("crates/{package}/{name}"));
            }
        }
    }
    sources
}

fn built_from(root: &Path, sources: &[String]) -> Option<String> {
    let git = |args: &[&str]| {
        // These would point git at some other repository than the one here.
        let out = Command::new("git")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .ok()
            .filter(|out| out.status.success())?;
        Some(String::from_utf8(out.stdout).ok()?.trim().to_string())
    };
    // An unpacked source archive can sit inside some other repository, whose
    // commit says nothing about these sources.
    let top = git(&["rev-parse", "--show-toplevel"])?;
    if Path::new(&top).canonicalize().ok()? != root.canonicalize().ok()? {
        return None;
    }
    let commit = git(&["rev-parse", "--short=12", "HEAD"])?;

    // A commit or a checkout can leave every source file as it was.
    let branch = git(&["symbolic-ref", "--quiet", "HEAD"]);
    for name in ["HEAD", "logs/HEAD", "reftable/tables.list"]
        .into_iter()
        .chain(branch.as_deref())
    {
        let path = root.join(git(&["rev-parse", "--git-path", name])?);
        if path.exists() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }

    let mut status = vec![
        "--no-optional-locks",
        "status",
        "--porcelain",
        "--untracked-files=no",
        "--",
    ];
    status.extend(sources.iter().map(String::as_str));
    Some(if git(&status)?.is_empty() {
        commit
    } else {
        format!("{commit}, modified")
    })
}
