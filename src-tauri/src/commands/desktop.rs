//! Native desktop integration: file pickers, opening URLs, and the build version.

use std::path::Path;

use tauri::AppHandle;

// ----------------------------------------------------------------- about

/// The version this build was compiled from, for the sidebar's wordmark.
/// Taken from `Cargo.toml`, which `tauri.conf.json` is kept in step with, so
/// there is one number to bump and no copy in the front end to drift.
#[tauri::command]
pub fn app_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

// ------------------------------------------------- native shell integration
//
// `withGlobalTauri` exposes only the core JS API, not the plugins' guest
// bindings, so the front end reaches these through our own commands instead.

/// Native "choose a private key" dialog. Returns `None` if the user cancelled.
#[tauri::command]
pub async fn pick_key_file(
    app: AppHandle,
    start_in: Option<String>,
    title: Option<String>,
) -> Result<Option<String>, String> {
    use tauri_plugin_dialog::DialogExt;

    // No extension filter: an OpenSSH key has no extension at all, and a
    // filtered dialog would grey it out.
    let mut builder = app
        .dialog()
        .file()
        .set_title(title.unwrap_or_else(|| "Choose a private key".into()));
    if let Some(dir) = start_in.filter(|d| Path::new(d).is_dir()) {
        builder = builder.set_directory(dir);
    }

    // The dialog must run off the async command thread or it deadlocks the runtime.
    let picked = tauri::async_runtime::spawn_blocking(move || builder.blocking_pick_file())
        .await
        .map_err(|e| format!("the file dialog failed: {e}"))?;

    Ok(picked.map(|p| p.to_string()))
}

/// Open a URL in the user's default browser.
#[tauri::command]
pub async fn open_url(app: AppHandle, url: String) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;

    let parsed = local_forward_url(&url)?;
    app.opener()
        .open_url(parsed.as_str(), None::<&str>)
        .map_err(|e| format!("could not open {parsed}: {e}"))
}

/// Only ever open a local forwarded port, never an arbitrary URL from the
/// page. The URL is parsed rather than prefix-matched: found in review,
/// `http://127.0.0.1:1@evil.example/` starts with the allowed prefix, yet
/// the browser reads `127.0.0.1:1` as a user name and goes to evil.example.
fn local_forward_url(raw: &str) -> Result<url::Url, String> {
    let refuse = || format!("refusing to open {}", raw.trim());
    let parsed = url::Url::parse(raw.trim()).map_err(|_| refuse())?;
    let local = matches!(parsed.scheme(), "http" | "https")
        && parsed.host() == Some(url::Host::Ipv4(std::net::Ipv4Addr::LOCALHOST))
        && parsed.port().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none();
    if local {
        Ok(parsed)
    } else {
        Err(refuse())
    }
}

#[cfg(test)]
mod tests {
    use super::local_forward_url;

    #[test]
    fn only_a_local_forwarded_port_is_opened() {
        assert!(local_forward_url("http://127.0.0.1:8080/app").is_ok());
        assert!(local_forward_url(" https://127.0.0.1:4443 ").is_ok());
        for bad in [
            "http://127.0.0.1:1@evil.example/",
            "http://user:pw@127.0.0.1:8080/",
            "http://127.0.0.1/",
            "http://127.0.0.1.evil.example:80/",
            "http://localhost:8080/",
            "file:///etc/passwd",
            "javascript:alert(1)",
        ] {
            assert!(local_forward_url(bad).is_err(), "{bad} was allowed");
        }
    }
}
