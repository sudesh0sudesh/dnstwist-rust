pub(crate) mod assets;

use crate::{Result, input, similarity::PNG_LIMIT};
use image::{
    ImageDecoder, ImageEncoder,
    codecs::png::{PngDecoder, PngEncoder},
};
use std::io::{Cursor, Seek, Write};
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const IMAGE: &str = "dnstwist-renderer:1";
const WIDTH: u32 = 1366;
const HEIGHT: u32 = 768;
const PROCESS_TIMEOUT: Duration = Duration::from_secs(35);
const RENDER: &str = r#"
cat > /tmp/input.html
chromium --headless --no-sandbox --disable-gpu --disable-dev-shm-usage \
  --disable-background-networking --disable-breakpad --disable-extensions \
  --no-first-run --user-data-dir=/tmp/profile --hide-scrollbars \
  --renderer-process-limit=2 --num-raster-threads=2 \
  --virtual-time-budget=1000 \
  --window-size=1366,768 --screenshot=/tmp/capture.png file:///tmp/input.html >&2
cat /tmp/capture.png
"#;

pub(crate) fn screenshot(html: &[u8], scripts: bool) -> Result<Vec<u8>> {
    let invocation = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let container = invocation.path().join("container.cid");
    let mut document = tempfile::tempfile()?;
    document.write_all(offline_document(html, scripts)?.as_bytes())?;
    document.rewind()?;

    let mut child = docker()
        .args([
            "run",
            "--rm",
            "--interactive",
            "--init",
            "--pull=never",
            "--network=none",
            "--read-only",
            "--user=65532:65532",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=256",
            "--memory=512m",
            "--cpus=2",
            "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=96m,mode=1777",
            "--entrypoint=/usr/bin/timeout",
            "--cidfile",
        ])
        .arg(&container)
        .args([
            IMAGE,
            "--kill-after=2s",
            "25s",
            "/bin/sh",
            "-eu",
            "-c",
            RENDER,
        ])
        .stdin(Stdio::from(document))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "could not start Docker for screenshot rendering")?;
    let stdout = child
        .stdout
        .take()
        .ok_or("renderer stdout is unavailable")?;
    let reader = std::thread::spawn(move || input::bounded(stdout, PNG_LIMIT, "screenshot PNG"));
    let result = wait(&mut child, PROCESS_TIMEOUT);
    if !matches!(&result, Ok(Some(status)) if status.success()) {
        let _ = child.kill();
        let _ = child.wait();
        if let Ok(id) = std::fs::read_to_string(&container) {
            remove_container(id.trim());
        }
    }
    let png = reader
        .join()
        .map_err(|_| "could not read screenshot output")??;
    match result? {
        Some(status) if status.success() => clean_png(&png),
        Some(_) => Err(
            "screenshot renderer failed; check the Docker daemon and dnstwist-renderer:1 image"
                .into(),
        ),
        None => Err("screenshot renderer timed out".into()),
    }
}

fn docker() -> Command {
    let mut command = Command::new("docker");
    command
        .env_remove("DOCKER_CONTEXT")
        .env_remove("DOCKER_HOST")
        .arg("--host=unix:///var/run/docker.sock");
    command
}

fn remove_container(id: &str) {
    if id.len() != 64 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return;
    }
    if let Ok(mut child) = docker()
        .args(["rm", "--force", id])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        && !matches!(wait(&mut child, Duration::from_secs(3)), Ok(Some(_)))
    {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn wait(child: &mut Child, limit: Duration) -> std::io::Result<Option<ExitStatus>> {
    let end = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= end {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn offline_document(html: &[u8], scripts: bool) -> Result<String> {
    let html = std::str::from_utf8(html).map_err(|_| "screenshot HTML must be UTF-8")?;
    let (sandbox, script_sources) = if scripts {
        ("allow-scripts", "'unsafe-inline' data:")
    } else {
        ("", "'none'")
    };
    let policy = |frames| {
        format!(
            r#"<!doctype html><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src {script_sources}; style-src 'unsafe-inline' data:; img-src data:; font-src data:; media-src data:; frame-src {frames}; form-action 'none'; base-uri 'none'">"#
        )
    };
    let mut document = policy("about:");
    document.push_str(&format!(r#"
<style>html,body,iframe{{width:100%;height:100%;margin:0;border:0;padding:0}}iframe{{display:block}}</style>
<iframe sandbox="{sandbox}" srcdoc=""#));
    let child = policy("'none'");
    for character in child.chars().chain(html.chars()) {
        match character {
            '&' => document.push_str("&amp;"),
            '<' => document.push_str("&lt;"),
            '"' => document.push_str("&quot;"),
            other => document.push(other),
        }
    }
    document.push_str("\"></iframe>");
    Ok(document)
}

fn clean_png(png: &[u8]) -> Result<Vec<u8>> {
    let decoder = PngDecoder::new(Cursor::new(png)).map_err(|_| "renderer did not return PNG")?;
    if decoder.dimensions() != (WIDTH, HEIGHT) {
        return Err("renderer returned unexpected screenshot dimensions".into());
    }
    let color = decoder.color_type();
    let mut pixels = vec![0; decoder.total_bytes() as usize];
    decoder
        .read_image(&mut pixels)
        .map_err(|_| "renderer returned an incomplete PNG")?;
    let mut png = Vec::new();
    PngEncoder::new(&mut png).write_image(&pixels, WIDTH, HEIGHT, color.into())?;
    Ok(png)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renderer_cannot_escape_the_sandboxed_document() {
        for scripts in [false, true] {
            let document =
                offline_document(br#""></iframe><script>test()</script>&"#, scripts).unwrap();
            let sandbox = if scripts { "allow-scripts" } else { "" };
            assert!(document.contains(&format!("<iframe sandbox=\"{sandbox}\" srcdoc=\"")));
            assert!(document.contains("&quot;>&lt;/iframe>&lt;script>test()&lt;/script>&amp;"));
            assert_eq!(document.matches("</iframe>").count(), 1);
            assert!(offline_document(b"\xff", scripts).is_err());
        }
    }
}
