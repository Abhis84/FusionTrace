// FusionTrace restricted Tauri v2 desktop entry point.
// No unrestricted shell plugin is exposed; only explicit typed commands are registered.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;

#[derive(Serialize)]
struct AppInfo {
    name: &'static str,
    version: &'static str,
    mode: &'static str,
    unrestricted_shell_enabled: bool,
}

#[tauri::command]
fn get_app_info() -> AppInfo {
    AppInfo {
        name: "FusionTrace",
        version: "0.6.0",
        mode: "hybrid_desktop",
        unrestricted_shell_enabled: false,
    }
}

#[tauri::command]
async fn check_backend_health(api_url: Option<String>) -> Result<bool, String> {
    let base = api_url.unwrap_or_else(|| "http://127.0.0.1:8000".to_string());
    // Restrict desktop health probe strictly to loopback addresses.
    if !(base.starts_with("http://127.0.0.1:") || base.starts_with("http://localhost:")) {
        return Err("Health check is restricted to loopback backend addresses.".to_string());
    }
    let url = format!("{}/api/v1/health", base.trim_end_matches('/'));
    let resp = reqwest::get(&url).await.map_err(|e| e.to_string())?;
    Ok(resp.status().is_success())
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .invoke_handler(tauri::generate_handler![get_app_info, check_backend_health])
        .run(tauri::generate_context!())
        .expect("error while running FusionTrace desktop application");
}
