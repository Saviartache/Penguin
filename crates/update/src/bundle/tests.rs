use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Available, Target, UpdateError, UpdateResult, checksum, install_archive};

const OLD: &str = "1.1.30";
const NEW: &str = "1.1.31";
const ICON: &str = "Contents/Resources/penguin.icns";
const BINARY: &str = "Contents/MacOS/penguin";

fn signed_app(root: &Path, version: &str) -> PathBuf {
    let app = root.join("Penguin.app");
    fs::create_dir_all(app.join("Contents/MacOS")).expect("каталог программы");
    fs::create_dir_all(app.join("Contents/Resources")).expect("каталог ресурсов");
    fs::copy("/usr/bin/true", app.join(BINARY)).expect("исполняемый файл");
    fs::write(app.join(ICON), version).expect("ресурс");
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>CFBundleName</key><string>Penguin</string>
    <key>CFBundleIdentifier</key><string>Saviartache.Penguin</string>
    <key>CFBundleExecutable</key><string>penguin</string>
    <key>CFBundleIconFile</key><string>penguin</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>{version}</string>
    <key>CFBundleVersion</key><string>{version}</string>
</dict></plist>"#
    );
    fs::write(app.join("Contents/Info.plist"), plist).expect("Info.plist");
    let status = Command::new("/usr/bin/codesign")
        .args([
            "--force",
            "--sign",
            "-",
            "--identifier",
            "Saviartache.Penguin",
        ])
        .arg(&app)
        .status()
        .expect("подпись приложения");
    assert!(status.success());
    app
}

fn install(source: &Path, app: &Path) -> UpdateResult<()> {
    let target = Target::current().expect("поставка macOS");
    symlink(target.member, source.join("penguin")).expect("ссылка на приложение");
    let zip = Command::new("/usr/bin/ditto")
        .args(["-c", "-k", "--norsrc"])
        .arg(source)
        .arg("-")
        .output()
        .expect("создание ZIP");
    assert!(zip.status.success());
    let available = Available {
        version: NEW.into(),
        archive_name: target.archive_name(&NEW.parse().expect("версия")),
        page_url: String::new(),
        archive_url: String::new(),
        sums_url: String::new(),
    };
    let digest = checksum::sha256_hex(&zip.stdout);
    let sums = format!("{digest}  {}\n", available.archive_name);
    install_archive(&zip.stdout, &sums, &available, &target, &app.join(BINARY))
}

fn assert_installed(app: &Path, version: &str) {
    assert_eq!(fs::read_to_string(app.join(ICON)).expect("ресурс"), version);
    let plist = fs::read_to_string(app.join("Contents/Info.plist")).expect("Info.plist");
    assert!(plist.contains(&format!("<string>{version}</string>")));
    let status = Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict"])
        .arg(app)
        .status()
        .expect("проверка подписи");
    assert!(status.success());
}

#[test]
fn replaces_the_executable_and_its_signed_resources_together() {
    let installed = tempfile::tempdir().expect("каталог установки");
    let source = tempfile::tempdir().expect("каталог поставки");
    let app = signed_app(installed.path(), OLD);
    signed_app(source.path(), NEW);

    install(source.path(), &app).expect("обновление");

    assert_installed(&app, NEW);
    assert_eq!(fs::read_dir(installed.path()).expect("каталог").count(), 1);
}

#[test]
fn rejects_a_tampered_resource_even_when_the_zip_checksum_matches() {
    let installed = tempfile::tempdir().expect("каталог установки");
    let source = tempfile::tempdir().expect("каталог поставки");
    let app = signed_app(installed.path(), OLD);
    let candidate = signed_app(source.path(), NEW);
    fs::write(candidate.join(ICON), b"tampered").expect("подмена ресурса");

    let error = install(source.path(), &app).expect_err("нарушена подпись приложения");
    assert!(matches!(error, UpdateError::Archive(_)), "{error}");

    assert_installed(&app, OLD);
    assert_eq!(fs::read_dir(installed.path()).expect("каталог").count(), 1);
}
