// SPDX-License-Identifier: LicenseRef-PADAM-1.3

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::{Deserialize, Serialize};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, PhysicalPosition, PhysicalSize, Url, WebviewWindow, WindowEvent};
use tauri_plugin_updater::UpdaterExt;

fn auto_update_enabled() -> bool {
    !matches!(
        env::var("PADAM_AUTO_UPDATE").as_deref(),
        Ok("0") | Ok("false") | Ok("no") | Ok("off")
    )
}

// 16.12.2026 (аудит Анкаа): F4 — установка обновления только по явному согласию владельца
// (PADAM_AUTO_UPDATE_INSTALL=1/true/yes/on), как сказано в CHANGELOG 0.8.0 и в комментарии у запуска.
// Раньше функция возвращала true для любого другого значения и при отсутствии переменной, и подписанное
// обновление ставилось молча на каждом Studio. Без переменной — только уведомление.
fn env_flag_on(value: Option<&str>) -> bool {
    matches!(
        value.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("1") | Some("true") | Some("yes") | Some("on")
    )
}

fn auto_install_enabled() -> bool {
    env_flag_on(env::var("PADAM_AUTO_UPDATE_INSTALL").ok().as_deref())
}

fn spawn_update_check(app_handle: AppHandle, ru: bool, install_allowed: bool) {
    tauri::async_runtime::spawn(async move {
        let updater = match app_handle.updater() {
            Ok(u) => u,
            Err(e) => {
                log_line(&format!("update_init_error={e}"));
                return;
            }
        };
        match updater.check().await {
            Ok(Some(update)) => {
                let ver = update.version.clone();
                log_line(&format!("update_available={ver}"));
                // 16.12.2026 (аудит Анкаа): F4 — решение «ставить или только сообщить» принимается один раз,
                // и текст уведомления говорит правду о том, что будет.
                let will_install = install_allowed && auto_install_enabled();
                if !will_install {
                    write_update_status(
                        "available",
                        &ver,
                        Some("install it from the release page, or set PADAM_AUTO_UPDATE_INSTALL=1 to install signed updates automatically"),
                    );
                    log_line(&format!("update_notify_only={ver}"));
                }
                #[cfg(windows)]
                {
                    let title = if ru {
                        "PADAM · NOCTURNE Studio — обновление"
                    } else {
                        "PADAM · NOCTURNE Studio — update"
                    };
                    let body = match (will_install, ru) {
                        (true, true) => format!("Скачивается и устанавливается подписанная версия {ver}…"),
                        (true, false) => format!("Downloading and installing signed release {ver}…"),
                        (false, true) => format!("Доступна подписанная версия {ver}. Автоустановка выключена (PADAM_AUTO_UPDATE_INSTALL=1 включает её)."),
                        (false, false) => format!("Signed release {ver} is available. Automatic install is off (PADAM_AUTO_UPDATE_INSTALL=1 turns it on)."),
                    };
                    let _ = tauri_winrt_notification::Toast::new(APP_IDENTIFIER)
                        .title(title)
                        .text1(&body)
                        .show();
                }
                if will_install {
                    // 26.11.2026: на Windows install() запускает установщик NSIS и сразу завершает
                    // процесс Studio — код после него не выполняется. Раньше фоновый python.exe
                    // останавливался ПОСЛЕ установки, то есть никогда: он держал файлы runtime,
                    // и установщик падал с «Невозможно открыть файл для записи ...pyd».
                    // Теперь: скачать → остановить python → установить.
                    let bytes = match update.download(|_, _| {}, || {}).await {
                        Ok(b) => b,
                        Err(e) => {
                            log_line(&format!("update_download_error={e}"));
                            return;
                        }
                    };
                    log_line(&format!("update_downloaded_stopping_backend={ver}"));
                    if let Some(guard) = app_handle.try_state::<Arc<ServerGuard>>() {
                        guard.shutdown();
                    }
                    match update.install(bytes) {
                        Ok(()) => {
                            log_line(&format!("update_installed_restarting={ver}"));
                            app_handle.restart();
                        }
                        Err(e) => {
                            // Установка не прошла — python уже остановлен; перезапуск поднимет его заново.
                            log_line(&format!("update_install_error={e}"));
                            app_handle.restart();
                        }
                    }
                }
            }
            Ok(None) => {
                write_update_status("up_to_date", PADAM_VERSION, None);
                log_line("update_up_to_date");
            }
            Err(e) => {
                let err_txt = e.to_string();
                let hint = if err_txt.contains("valid release JSON") {
                    " (missing or invalid latest.json/.sig on GitHub Releases)"
                } else {
                    ""
                };
                write_update_status("error", PADAM_VERSION, Some(&format!("{err_txt}{hint}")));
                log_line(&format!("update_check_error={err_txt}{hint}"));
            }
        }
    });
}

fn write_update_status(status: &str, version: &str, detail: Option<&str>) {
    let payload = serde_json::json!({
        "status": status,
        "version": version,
        "detail": detail,
    });
    if let Ok(txt) = serde_json::to_string_pretty(&payload) {
        let _ = fs::write(app_data_dir().join("update_status.json"), txt);
    }
}

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const APP_IDENTIFIER: &str = "com.codeofdigitaleternity.padam.studio";
const PADAM_VERSION: &str = env!("PADAM_VERSION");

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WindowGeom {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    maximized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackendPidInfo {
    pid: u32,
    port: u16,
    version: String,
    started_by_pid: u32,
}

#[cfg(windows)]
mod win_job {
    use core::ffi::c_void;

    const JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const PROCESS_SET_QUOTA: u32 = 0x0100;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const SYNCHRONIZE: u32 = 0x0010_0000;

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectBasicLimitInfo {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_op_count: u64,
        write_op_count: u64,
        other_op_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    pub struct JobObjectExtendedLimitInfo {
        basic_limit_information: JobObjectBasicLimitInfo,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *const c_void, lp_name: *const u16) -> isize;
        fn SetInformationJobObject(
            h_job: isize,
            job_object_information_class: u32,
            lp_job_object_information: *const c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> isize;
        fn AssignProcessToJobObject(h_job: isize, h_process: isize) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }

    /// Windows Job Object гарантированно завершает дочерний python.exe при любом закрытии Studio.
    pub struct WinJobObject {
        handle: isize,
    }

    unsafe impl Send for WinJobObject {}
    unsafe impl Sync for WinJobObject {}

    impl WinJobObject {
        pub fn create_kill_on_close() -> Option<Self> {
            let handle = unsafe { CreateJobObjectW(core::ptr::null(), core::ptr::null()) };
            if handle == 0 {
                return None;
            }
            let mut info = JobObjectExtendedLimitInfo::default();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS,
                    (&info as *const JobObjectExtendedLimitInfo).cast::<c_void>(),
                    core::mem::size_of::<JobObjectExtendedLimitInfo>() as u32,
                )
            };
            if ok == 0 {
                unsafe { CloseHandle(handle) };
                return None;
            }
            Some(Self { handle })
        }

        pub fn assign_pid(&self, pid: u32) -> bool {
            let proc_h = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE | SYNCHRONIZE, 0, pid) };
            if proc_h == 0 {
                return false;
            }
            let ok = unsafe { AssignProcessToJobObject(self.handle, proc_h) };
            unsafe { CloseHandle(proc_h) };
            ok != 0
        }
    }

    impl Drop for WinJobObject {
        fn drop(&mut self) {
            if self.handle != 0 {
                unsafe { CloseHandle(self.handle) };
                self.handle = 0;
            }
        }
    }
}

struct ServerGuard {
    child: Mutex<Option<Child>>,
    #[cfg(windows)]
    job: Mutex<Option<win_job::WinJobObject>>,
    port: u16,
    token: String,
    stopping: AtomicBool,
}

fn backend_pid_path() -> PathBuf {
    app_data_dir().join("backend.pid")
}

fn write_backend_pid(pid: u32, port: u16) {
    let info = BackendPidInfo {
        pid,
        port,
        version: PADAM_VERSION.to_string(),
        started_by_pid: std::process::id(),
    };
    if let Ok(txt) = serde_json::to_string(&info) {
        let _ = fs::write(backend_pid_path(), txt);
    }
}

fn clear_backend_pid_if_matches(pid: Option<u32>) {
    let p = backend_pid_path();
    if let Some(target_pid) = pid {
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(info) = serde_json::from_str::<BackendPidInfo>(&raw) {
                if info.pid != target_pid {
                    return;
                }
            }
        }
    }
    let _ = fs::remove_file(p);
}

#[cfg(windows)]
fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let mut cmd = Command::new("tasklist");
    cmd.args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"]);
    cmd.creation_flags(CREATE_NO_WINDOW);
    if let Ok(out) = cmd.output() {
        let s = String::from_utf8_lossy(&out.stdout);
        return s.contains(&format!("\"{pid}\""));
    }
    false
}

#[cfg(windows)]
fn terminate_stale_padam_backend_pid(pid: u32) -> bool {
    let ps = if PathBuf::from(r"C:\Windows\Sysnative\WindowsPowerShell\v1.0\powershell.exe").is_file() {
        r"C:\Windows\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
    } else {
        // 64-битная программа Sysnative не видит: полный путь вместо поиска по имени, чужой powershell.exe рядом не запустится.
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    };
    let script = format!(
        "$p = Get-CimInstance Win32_Process -Filter 'ProcessId = {pid}' -ErrorAction SilentlyContinue; if ($p -and $p.CommandLine -match 'padam\\.api' -and $p.CommandLine -match '--ui') {{ Stop-Process -Id {pid} -Force -ErrorAction SilentlyContinue; Write-Output 'KILLED' }}"
    );
    let mut cmd = Command::new(ps);
    cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-Command", &script]);
    cmd.creation_flags(CREATE_NO_WINDOW);
    if let Ok(out) = cmd.output() {
        return String::from_utf8_lossy(&out.stdout).contains("KILLED");
    }
    false
}

// 16.12.2026: на macOS и Linux обе функции были заглушками — после сбоя Studio старый сервер оставался висеть.
#[cfg(not(windows))]
fn is_process_alive(pid: u32) -> bool {
    pid != 0
        && Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|st| st.success())
            .unwrap_or(false)
}

#[cfg(not(windows))]
fn is_padam_backend_command(cmdline: &str) -> bool {
    cmdline.contains("padam.api") && cmdline.contains("--ui")
}

#[cfg(not(windows))]
fn terminate_stale_padam_backend_pid(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let id = pid.to_string();
    let ours = Command::new("ps")
        .args(["-o", "command=", "-p", &id])
        .output()
        .map(|o| is_padam_backend_command(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or(false);
    ours && Command::new("kill")
        .arg(&id)
        .status()
        .map(|st| st.success())
        .unwrap_or(false)
}

fn cleanup_stale_backend_before_spawn() {
    let p = backend_pid_path();
    let raw = match fs::read_to_string(&p) {
        Ok(s) => s,
        Err(_) => return,
    };
    let info: BackendPidInfo = match serde_json::from_str(&raw) {
        Ok(i) => i,
        Err(_) => {
            let _ = fs::remove_file(&p);
            return;
        }
    };
    let parent_alive = is_process_alive(info.started_by_pid);
    if !parent_alive || info.version != PADAM_VERSION {
        if terminate_stale_padam_backend_pid(info.pid) {
            log_line(&format!(
                "cleaned_stale_backend pid={} old_ver={} new_ver={}",
                info.pid, info.version, PADAM_VERSION
            ));
        }
        let _ = fs::remove_file(&p);
    }
}

impl ServerGuard {
    fn attach_child_job(&self, child: &Child) {
        write_backend_pid(child.id(), self.port);
        #[cfg(windows)]
        {
            if let Ok(mut jg) = self.job.lock() {
                if jg.is_none() {
                    *jg = win_job::WinJobObject::create_kill_on_close();
                }
                if let Some(ref job) = *jg {
                    let ok = job.assign_pid(child.id());
                    log_line(&format!("job_assign pid={} ok={ok}", child.id()));
                }
            }
        }
    }

    fn child_exited(&self) -> bool {
        match self.child.lock() {
            Ok(mut g) => matches!(g.as_mut().map(|ch| ch.try_wait()), Some(Ok(Some(_)))),
            Err(_) => false,
        }
    }

    fn stop_child_only(&self) {
        let _ = local_http_request(self.port, "POST", "/shutdown", &self.token, Some("{}"));
        let mut stopped_pid: Option<u32> = None;
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut ch) = guard.take() {
                stopped_pid = Some(ch.id());
                let deadline = Instant::now() + Duration::from_millis(1500);
                loop {
                    if let Ok(Some(_)) = ch.try_wait() {
                        break;
                    }
                    if Instant::now() >= deadline {
                        let _ = ch.kill();
                        let _ = ch.wait();
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(40));
                }
            }
        }
        clear_backend_pid_if_matches(stopped_pid);
        #[cfg(windows)]
        if let Ok(mut jg) = self.job.lock() {
            *jg = None;
        }
    }

    fn restart_python(&self, app: &AppHandle, db_arg: Option<&str>) -> bool {
        if self.stopping.load(Ordering::SeqCst) {
            return false;
        }
        self.stop_child_only();
        std::thread::sleep(Duration::from_millis(150));
        match spawn_padam_server(app, self.port, &self.token, db_arg) {
            Ok(new_ch) => {
                self.attach_child_job(&new_ch);
                if let Ok(mut guard) = self.child.lock() {
                    *guard = Some(new_ch);
                }
                let deadline = Instant::now() + Duration::from_secs(12);
                while !self.stopping.load(Ordering::SeqCst) && Instant::now() < deadline {
                    if let Some((200, _)) = local_http_request(self.port, "GET", "/health", &self.token, None) {
                        log_line(&format!("hot_restarted_python_backend port={}", self.port));
                        return true;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                log_line("hot_restart_health_timeout");
                false
            }
            Err(e) => {
                log_line(&format!("hot_restart_spawn_error={e}"));
                false
            }
        }
    }

    fn shutdown(&self) {
        if self.stopping.swap(true, Ordering::SeqCst) {
            return;
        }
        self.stop_child_only();
    }
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn env_lang_override(cli_lang: Option<&str>) -> Option<String> {
    let raw = cli_lang
        .map(|s| s.to_string())
        .or_else(|| env::var("PADAM_LANG").ok())?;
    let low = raw.trim().to_ascii_lowercase();
    if low.is_empty() || low == "system" {
        return None;
    }
    for code in ["ru", "en", "es", "zh"] {
        if low.starts_with(code) {
            return Some(code.to_string());
        }
    }
    None
}

#[cfg(windows)]
fn is_russian_ui(cli_lang: Option<&str>) -> bool {
    if let Some(code) = env_lang_override(cli_lang) {
        return code == "ru";
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetUserDefaultUILanguage() -> u16;
    }
    let lang_id = unsafe { GetUserDefaultUILanguage() };
    (lang_id & 0x03ff) == 0x19
}

#[cfg(not(windows))]
fn is_russian_ui(cli_lang: Option<&str>) -> bool {
    if let Some(code) = env_lang_override(cli_lang) {
        return code == "ru";
    }
    system_locale()
        .map(|v| v.to_ascii_lowercase().starts_with("ru"))
        .unwrap_or(false)
}

/// Язык системы на macOS и Linux. Программа, открытая из Finder, не получает LANG, поэтому на macOS язык
/// берётся из настроек системы (AppleLocale), иначе русский Mac видел бы английские сообщения.
#[cfg(not(windows))]
fn system_locale() -> Option<String> {
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(v) = env::var(var) {
            if !v.trim().is_empty() {
                return Some(v);
            }
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(out) = Command::new("defaults").args(["read", "-g", "AppleLocale"]).output() {
        let v: String = String::from_utf8_lossy(&out.stdout)
            .trim()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        if !v.is_empty() {
            return Some(format!("{}.UTF-8", v.replace('-', "_")));
        }
    }
    None
}

/// Где Studio держит журналы и положение окна. 16.12.2026: на macOS и Linux папка создавалась прямо в домашней;
/// теперь — в принятом системой месте. Тот же путь считает `padam.desktop.studio_data_dir` в Python.
fn app_data_base(local: Option<PathBuf>, xdg: Option<PathBuf>, home: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = local {
        return dir;
    }
    if cfg!(target_os = "macos") {
        if let Some(h) = home {
            return h.join("Library").join("Application Support");
        }
    } else if let Some(x) = xdg.filter(|p| p.is_absolute()) {
        return x;
    } else if let Some(h) = home {
        return h.join(".local").join("share");
    }
    env::temp_dir()
}

fn app_data_dir() -> PathBuf {
    let dir = app_data_base(
        env::var_os("LOCALAPPDATA").map(PathBuf::from),
        env::var_os("XDG_DATA_HOME").map(PathBuf::from),
        env::var_os("HOME").map(PathBuf::from),
    )
    .join("PADAM Studio");
    let _ = fs::create_dir_all(&dir);
    dir
}

fn log_line(msg: &str) {
    let path = app_data_dir().join("desktop.log");
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{msg}");
    }
}

fn generate_token() -> String {
    let mut raw = [0u8; 24];
    getrandom::getrandom(&mut raw).expect("CSPRNG failure");
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

fn pick_free_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback");
    listener.local_addr().expect("local addr").port()
}

/// Python для локального сервера и признак «встроенный». 16.12.2026: на macOS и Linux пакет не содержал Python, а
/// запасной вариант был `python`, которого на macOS нет: окно оставалось на заставке. Теперь Python лежит в
/// runtime/python/bin, а запасной вариант там — python3.
fn resolve_python_bin(app: &AppHandle) -> (PathBuf, bool) {
    if let Ok(custom) = env::var("PADAM_PYTHON") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return (PathBuf::from(trimmed), false);
        }
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(res_dir) = app.path().resource_dir() {
        candidates.push(res_dir.join("runtime").join("python.exe"));
        candidates.push(res_dir.join("runtime").join("python").join("bin").join("python3"));
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("runtime").join("python.exe"));
            candidates.push(dir.join("runtime").join("python").join("bin").join("python3"));
        }
    }
    for cand in candidates {
        if cand.is_file() {
            return (cand, true);
        }
    }
    (PathBuf::from(if cfg!(windows) { "python" } else { "python3" }), false)
}

fn spawn_padam_server(
    app: &AppHandle,
    port: u16,
    token: &str,
    db_arg: Option<&str>,
) -> std::io::Result<Child> {
    let (python_bin, bundled) = resolve_python_bin(app);
    log_line(&format!("python={} bundled={bundled}", python_bin.display()));
    let log_path = app_data_dir().join("server.log");
    let stdout_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&log_path)
        .or_else(|_| {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(app_data_dir().join(format!("server-{port}.log")))
        });
    let stderr_file = OpenOptions::new().create(true).append(true).open(&log_path);

    let mut cmd = Command::new(&python_bin);
    cmd.args([
        "-m",
        "padam.api",
        "--ui",
        "--host",
        "127.0.0.1",
        "--port",
        &port.to_string(),
    ]);
    if bundled {
        // AppImage задаёт PYTHONHOME и PYTHONPATH на свой каталог — встроенный Python с ними не стартует.
        cmd.env_remove("PYTHONHOME");
        cmd.env_remove("PYTHONPATH");
        cmd.env("PYTHONNOUSERSITE", "1");
        // Пакет может лежать в месте, закрытом на запись, а подпись .app не терпит новых файлов внутри.
        cmd.env("PYTHONDONTWRITEBYTECODE", "1");
    }
    #[cfg(not(windows))]
    if env::var_os("LANG").is_none() {
        if let Some(loc) = system_locale() {
            cmd.env("LANG", loc);
        }
    }
    cmd.env("PADAM_API_TOKEN", token);
    cmd.env("PADAM_ALLOW_SHUTDOWN", "1");
    if let Ok(exe) = env::current_exe() {
        cmd.env("PADAM_DESKTOP_EXE", exe);
    }
    if let Some(db) = db_arg {
        cmd.env("PADAM_DB", db);
    }
    if let Ok(f) = stdout_file {
        cmd.stdout(Stdio::from(f));
    } else {
        cmd.stdout(Stdio::null());
    }
    if let Ok(f) = stderr_file {
        cmd.stderr(Stdio::from(f));
    } else {
        cmd.stderr(Stdio::null());
    }
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    cmd.spawn()
}

fn local_http_request(
    port: u16,
    method: &str,
    path: &str,
    token: &str,
    json_body: Option<&str>,
) -> Option<(u16, Vec<u8>)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));

    let body_bytes = json_body.unwrap_or("").as_bytes();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n"
    );
    if !body_bytes.is_empty() || method == "POST" {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).ok()?;
    }

    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let hdr_end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&buf[..hdr_end]).ok()?;
    let status = head
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()?;
    Some((status, buf[hdr_end + 4..].to_vec()))
}

fn load_window_geometry() -> Option<WindowGeom> {
    let raw = fs::read_to_string(app_data_dir().join("window-state.json")).ok()?;
    let g: WindowGeom = serde_json::from_str(&raw).ok()?;
    if g.width < 390 || g.height < 640 || g.x < -3000 || g.y < -3000 {
        return None;
    }
    Some(g)
}

fn save_window_geometry(win: &tauri::Window) {
    if win.is_minimized().unwrap_or(false) {
        return;
    }
    let maximized = win.is_maximized().unwrap_or(false);
    let pos = win.outer_position().ok();
    let size = win.inner_size().ok();
    if let (Some(p), Some(s)) = (pos, size) {
        if s.width >= 390 && s.height >= 640 && p.x > -3000 && p.y > -3000 {
            let geom = WindowGeom {
                x: p.x,
                y: p.y,
                width: s.width,
                height: s.height,
                maximized,
            };
            if let Ok(txt) = serde_json::to_string_pretty(&geom) {
                let _ = fs::write(app_data_dir().join("window-state.json"), txt);
            }
        }
    }
}

fn save_webview_geometry(win: &WebviewWindow) {
    if win.is_minimized().unwrap_or(false) {
        return;
    }
    let maximized = win.is_maximized().unwrap_or(false);
    let pos = win.outer_position().ok();
    let size = win.inner_size().ok();
    if let (Some(p), Some(s)) = (pos, size) {
        if s.width >= 390 && s.height >= 640 && p.x > -3000 && p.y > -3000 {
            let geom = WindowGeom {
                x: p.x,
                y: p.y,
                width: s.width,
                height: s.height,
                maximized,
            };
            if let Ok(txt) = serde_json::to_string_pretty(&geom) {
                let _ = fs::write(app_data_dir().join("window-state.json"), txt);
            }
        }
    }
}

fn apply_saved_geometry(win: &WebviewWindow) {
    if let Some(g) = load_window_geometry() {
        let w = g.width.clamp(390, 3840);
        let h = g.height.clamp(640, 2160);
        let _ = win.set_size(PhysicalSize::new(w, h));
        if g.x >= -100 && g.y >= -100 && g.x < 3200 && g.y < 1800 {
            let _ = win.set_position(PhysicalPosition::new(g.x, g.y));
        }
        if g.maximized {
            let _ = win.maximize();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DesktopIpcInfo {
    port: u16,
    token: String,
    pid: u32,
    version: String,
    #[serde(default)]
    session_id: u32,
    #[serde(default)]
    desktop_name: String,
}

#[cfg(windows)]
fn current_session_id() -> u32 {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcessId() -> u32;
        fn ProcessIdToSessionId(pid: u32, session_id: *mut u32) -> i32;
    }
    let mut sid: u32 = 0;
    unsafe {
        let pid = GetCurrentProcessId();
        let _ = ProcessIdToSessionId(pid, &mut sid as *mut u32);
    }
    sid
}

#[cfg(not(windows))]
fn current_session_id() -> u32 {
    0
}

#[cfg(windows)]
fn current_desktop_name() -> String {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentThreadId() -> u32;
    }
    #[link(name = "user32")]
    extern "system" {
        fn GetThreadDesktop(thread_id: u32) -> *mut std::ffi::c_void;
        fn GetUserObjectInformationW(
            obj: *mut std::ffi::c_void,
            index: i32,
            info: *mut std::ffi::c_void,
            len: u32,
            needed: *mut u32,
        ) -> i32;
    }
    const UOI_NAME: i32 = 2;
    unsafe {
        let hdesk = GetThreadDesktop(GetCurrentThreadId());
        if hdesk.is_null() {
            return "Default".to_string();
        }
        let mut buf: [u16; 128] = [0; 128];
        let mut needed: u32 = 0;
        let ok = GetUserObjectInformationW(
            hdesk,
            UOI_NAME,
            buf.as_mut_ptr() as *mut std::ffi::c_void,
            (buf.len() * 2) as u32,
            &mut needed as *mut u32,
        );
        if ok == 0 {
            return "Default".to_string();
        }
        let nul = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let name = String::from_utf16_lossy(&buf[..nul]);
        if name.is_empty() { "Default".to_string() } else { name }
    }
}

#[cfg(not(windows))]
fn current_desktop_name() -> String {
    "Default".to_string()
}

#[cfg(windows)]
fn allow_foreground_for_pid(pid: u32) {
    #[link(name = "user32")]
    extern "system" {
        fn AllowSetForegroundWindow(pid: u32) -> i32;
    }
    if pid != 0 {
        unsafe {
            let _ = AllowSetForegroundWindow(pid);
        }
    }
}

#[cfg(not(windows))]
fn allow_foreground_for_pid(_pid: u32) {}

fn desktop_ipc_path() -> PathBuf {
    app_data_dir().join("desktop_ipc.json")
}

fn write_desktop_ipc(info: &DesktopIpcInfo) {
    if let Ok(txt) = serde_json::to_string(info) {
        let p = desktop_ipc_path();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            if let Ok(mut f) = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&p) {
                let _ = f.write_all(txt.as_bytes());
                return;
            }
        }
        let _ = fs::write(&p, txt);
    }
}

fn remove_desktop_ipc_if_mine() {
    let p = desktop_ipc_path();
    if let Ok(raw) = fs::read_to_string(&p) {
        if let Ok(info) = serde_json::from_str::<DesktopIpcInfo>(&raw) {
            if info.pid == std::process::id() {
                let _ = fs::remove_file(&p);
            }
        }
    }
}

fn send_desktop_ipc_command(info: &DesktopIpcInfo, cmd: &str) -> bool {
    let addr = format!("127.0.0.1:{}", info.port);
    let sock = match addr.parse() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let mut stream = match TcpStream::connect_timeout(&sock, Duration::from_millis(700)) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1200)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(700)));
    let line = format!("{} {}\n", info.token, cmd);
    if stream.write_all(line.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 64];
    match stream.read(&mut buf) {
        Ok(n) if n > 0 => String::from_utf8_lossy(&buf[..n]).contains("OK"),
        _ => false,
    }
}

fn try_handoff_to_running_instance(tab: Option<&str>, start_minimized: bool) -> bool {
    let raw = match fs::read_to_string(desktop_ipc_path()) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let info: DesktopIpcInfo = match serde_json::from_str(&raw) {
        Ok(i) => i,
        Err(_) => return false,
    };
    if info.port == 0 || info.token.is_empty() {
        return false;
    }
    let cur_sid = current_session_id();
    let cur_desk = current_desktop_name();
    let same_desktop = info.session_id == cur_sid
        && !info.desktop_name.is_empty()
        && info.desktop_name.eq_ignore_ascii_case(&cur_desk);
    if info.version == PADAM_VERSION && same_desktop {
        allow_foreground_for_pid(info.pid);
        let cmd = if start_minimized {
            "PING".to_string()
        } else if let Some(t) = tab {
            format!("WAKE {t}")
        } else {
            "WAKE".to_string()
        };
        if send_desktop_ipc_command(&info, &cmd) {
            log_line(&format!(
                "single_instance_handoff pid={} sid={} desk={} cmd={}",
                info.pid, cur_sid, cur_desk, cmd
            ));
            return true;
        }
        return false;
    }
    if send_desktop_ipc_command(&info, "QUIT") {
        log_line(&format!("stopping_old_desktop old_ver={} new_ver={}", info.version, PADAM_VERSION));
        let deadline = Instant::now() + Duration::from_millis(2500);
        while Instant::now() < deadline {
            if !send_desktop_ipc_command(&info, "PING") {
                break;
            }
            std::thread::sleep(Duration::from_millis(80));
        }
    }
    false
}

fn spawn_desktop_ipc_listener(app: AppHandle, guard: Arc<ServerGuard>, token: String) {
    let listener = match TcpListener::bind(("127.0.0.1", 0)) {
        Ok(l) => l,
        Err(e) => {
            log_line(&format!("ipc_bind_error={e}"));
            return;
        }
    };
    let port = match listener.local_addr() {
        Ok(a) => a.port(),
        Err(_) => return,
    };
    write_desktop_ipc(&DesktopIpcInfo {
        port,
        token: token.clone(),
        pid: std::process::id(),
        version: PADAM_VERSION.to_string(),
        session_id: current_session_id(),
        desktop_name: current_desktop_name(),
    });
    std::thread::spawn(move || {
        for stream_res in listener.incoming() {
            if guard.stopping.load(Ordering::SeqCst) {
                break;
            }
            let mut stream = match stream_res {
                Ok(s) => s,
                Err(_) => continue,
            };
            let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
            let mut buf = [0u8; 512];
            let n = match stream.read(&mut buf) {
                Ok(n) if n > 0 => n,
                _ => continue,
            };
            let line = String::from_utf8_lossy(&buf[..n]);
            let parts: Vec<&str> = line.trim().split_whitespace().collect();
            if parts.is_empty() || parts[0] != token {
                let _ = stream.write_all(b"ERR\n");
                continue;
            }
            let cmd = parts.get(1).copied().unwrap_or("");
            match cmd {
                "PING" => {
                    let _ = stream.write_all(b"OK\n");
                }
                "WAKE" => {
                    let tab = parts.get(2).copied().map(|s| s.to_string());
                    let app_ui = app.clone();
                    let _ = app.run_on_main_thread(move || {
                        show_studio_window(&app_ui, tab.as_deref());
                    });
                    let _ = stream.write_all(b"OK\n");
                }
                "QUIT" => {
                    let _ = stream.write_all(b"OK\n");
                    remove_desktop_ipc_if_mine();
                    guard.shutdown();
                    app.exit(0);
                    break;
                }
                _ => {
                    let _ = stream.write_all(b"ERR\n");
                }
            }
        }
    });
}

fn show_studio_window(app: &AppHandle, tab: Option<&str>) {
    if let Some(win) = app.get_webview_window("main") {
        let v0 = win.is_visible().ok();
        let _ = win.set_skip_taskbar(false);
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_always_on_top(true);
        let _ = win.set_focus();
        let _ = win.set_always_on_top(false);
        save_webview_geometry(&win);
        let v1 = win.is_visible().ok();
        log_line(&format!("wake_window before={v0:?} after={v1:?}"));
        if let Some(t) = tab {
            let clean_tab: String = t
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            if !clean_tab.is_empty() {
                let js = format!("location.hash = '#tab={clean_tab}';");
                let _ = win.eval(&js);
            }
        }
    }
}

#[cfg(windows)]
fn send_quarantine_toast(count: u64, ru: bool) {
    let body = if ru {
        format!("Агент хотел записать похожее на приказ — проверь (на проверке: {count})")
    } else {
        format!("Agent write looked like a command — check review queue (held: {count})")
    };
    let primary = tauri_winrt_notification::Toast::new(APP_IDENTIFIER)
        .title("PADAM · NOCTURNE Studio")
        .text1(&body)
        .show();
    if let Err(err) = primary {
        log_line(&format!("toast_primary_error={err:?}"));
        let _ = tauri_winrt_notification::Toast::new(tauri_winrt_notification::Toast::POWERSHELL_APP_ID)
            .title("PADAM · NOCTURNE Studio")
            .text1(&body)
            .show();
    } else {
        log_line(&format!("toast_sent quarantined={count}"));
    }
}

/// 16.12.2026: на macOS и Linux уведомления не было вовсе. Текст постоянный, из записи агента в команду ничего не идёт.
#[cfg(not(windows))]
fn send_quarantine_toast(count: u64, ru: bool) {
    let body = if ru {
        format!("Агент хотел записать похожее на приказ — проверь (на проверке: {count})")
    } else {
        format!("Agent write looked like a command — check review queue (held: {count})")
    };
    let title = "PADAM · NOCTURNE Studio";
    let mut cmd = if cfg!(target_os = "macos") {
        let mut c = Command::new("osascript");
        c.args(["-e", &format!("display notification \"{body}\" with title \"{title}\"")]);
        c
    } else {
        let mut c = Command::new("notify-send");
        c.args(["--app-name=PADAM Studio", title, &body]);
        c
    };
    std::thread::spawn(move || match cmd.stdout(Stdio::null()).stderr(Stdio::null()).status() {
        Ok(st) => log_line(&format!("toast_sent quarantined={count} ok={}", st.success())),
        Err(e) => log_line(&format!("toast_error={e}")),
    });
}

fn extract_quarantined_count(body: &[u8]) -> Option<u64> {
    let val: serde_json::Value = serde_json::from_slice(body).ok()?;
    val.get("stats")?.get("quarantined")?.as_u64()
}

struct CliArgs {
    minimized: bool,
    db: Option<String>,
    lang: Option<String>,
    tab: Option<String>,
    theme: Option<String>,
}

fn parse_cli_args() -> CliArgs {
    let mut args = CliArgs {
        minimized: false,
        db: None,
        lang: None,
        tab: None,
        theme: None,
    };
    let mut it = env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--minimized" | "--tray" => args.minimized = true,
            "--db" => args.db = it.next(),
            "--lang" => args.lang = it.next(),
            "--tab" => args.tab = it.next(),
            "--theme" => args.theme = it.next(),
            _ => {}
        }
    }
    args
}

fn main() {
    std::panic::set_hook(Box::new(|info| {
        log_line(&format!("desktop_panic={info}"));
    }));
    let t0 = Instant::now();
    let cli = parse_cli_args();
    let start_minimized = cli.minimized;
    let db_arg = cli.db;
    let lang_override = env_lang_override(cli.lang.as_deref());
    let tab_override = cli.tab.filter(|s| {
        !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    });
    if try_handoff_to_running_instance(tab_override.as_deref(), start_minimized) {
        return;
    }
    #[cfg(windows)]
    if env::var_os("WEBVIEW2_USER_DATA_FOLDER").is_none() {
        let desk_safe: String = current_desktop_name()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        let wv_dir = app_data_dir().join(format!("EBWebView_s{}_{}", current_session_id(), desk_safe));
        let _ = fs::create_dir_all(&wv_dir);
        env::set_var("WEBVIEW2_USER_DATA_FOLDER", &wv_dir);
    }
    let theme_override = cli.theme.filter(|s| s == "light" || s == "dark");
    let ru = is_russian_ui(cli.lang.as_deref());
    let port = pick_free_port();
    let token = generate_token();

    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(move |app| {
            cleanup_stale_backend_before_spawn();
            let child = spawn_padam_server(app.handle(), port, &token, db_arg.as_deref())
                .map_err(|e| {
                    log_line(&format!("spawn_error={e}"));
                    e
                })?;

            let guard = Arc::new(ServerGuard {
                child: Mutex::new(None),
                #[cfg(windows)]
                job: Mutex::new(None),
                port,
                token: token.clone(),
                stopping: AtomicBool::new(false),
            });
            guard.attach_child_job(&child);
            if let Ok(mut g) = guard.child.lock() {
                *g = Some(child);
            }
            app.manage(guard.clone());
            spawn_desktop_ipc_listener(app.handle().clone(), guard.clone(), token.clone());

            let review_label = if ru { "На проверке: 0" } else { "Pending review: 0" };
            let open_label = if ru { "Открыть PADAM Studio" } else { "Open PADAM Studio" };
            let sleep_label = if ru { "Сон NOCTURNE" } else { "Run NOCTURNE Sleep" };
            let update_label = if ru {
                "Проверить обновления"
            } else {
                "Check for Updates"
            };
            let quit_label = if ru { "Выход" } else { "Quit" };

            let review_item = MenuItem::with_id(app, "review", review_label, true, None::<&str>)?;
            let open_item = MenuItem::with_id(app, "open", open_label, true, None::<&str>)?;
            let sleep_item = MenuItem::with_id(app, "sleep", sleep_label, true, None::<&str>)?;
            let update_item = MenuItem::with_id(app, "update", update_label, true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let quit_item = MenuItem::with_id(app, "quit", quit_label, true, None::<&str>)?;

            let tray_menu = Menu::with_items(
                app,
                &[
                    &review_item,
                    &open_item,
                    &sleep_item,
                    &update_item,
                    &sep,
                    &quit_item,
                ],
            )?;

            let icon = app
                .default_window_icon()
                .cloned()
                .expect("default window icon configured");

            let guard_menu = guard.clone();
            let review_for_sleep = review_item.clone();
            let tray = TrayIconBuilder::with_id("padam-tray")
                .icon(icon)
                .tooltip(format!("PADAM · NOCTURNE Studio {PADAM_VERSION}"))
                .menu(&tray_menu)
                .show_menu_on_left_click(false)
                .on_tray_icon_event(|tray_icon, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_studio_window(tray_icon.app_handle(), None);
                    }
                })
                .on_menu_event(move |app_handle, event| match event.id.as_ref() {
                    "open" => show_studio_window(app_handle, None),
                    "review" => show_studio_window(app_handle, Some("review")),
                    "sleep" => {
                        let p = guard_menu.port;
                        let tk = guard_menu.token.clone();
                        let item_c = review_for_sleep.clone();
                        std::thread::spawn(move || {
                            let _ = local_http_request(p, "POST", "/sleep", &tk, Some("{}"));
                            if let Some((200, body)) =
                                local_http_request(p, "GET", "/overview", &tk, None)
                            {
                                if let Some(q) = extract_quarantined_count(&body) {
                                    let label = if ru {
                                        format!("На проверке: {q}")
                                    } else {
                                        format!("Pending review: {q}")
                                    };
                                    let _ = item_c.set_text(label);
                                }
                            }
                        });
                    }
                    // 16.12.2026 (аудит Анкаа): F4 — клик владельца в трее; установка всё равно только при
                    // PADAM_AUTO_UPDATE_INSTALL=1 (auto_install_enabled), иначе — уведомление.
                    "update" => spawn_update_check(app_handle.clone(), ru, true),
                    "quit" => {
                        guard_menu.shutdown();
                        app_handle.exit(0);
                    }
                    _ => {}
                })
                .build(app)?;

            if let Some(win) = app.get_webview_window("main") {
                let _ = win.set_title(&format!("PADAM · NOCTURNE Studio {PADAM_VERSION}"));
                apply_saved_geometry(&win);
                if !start_minimized {
                    let _ = win.show();
                    let _ = win.set_focus();
                }
                save_webview_geometry(&win);
            }

            // Фоновый поток ожидания /health, навигации на локальную Studio и наблюдения очереди (Г8)
            let app_bg = app.handle().clone();
            let guard_bg = guard.clone();
            let review_bg = review_item.clone();
            let tray_bg = tray.clone();
            let token_bg = token.clone();
            let db_arg_bg = db_arg.clone();
            std::thread::spawn(move || {
                // 16.12.2026: первый запуск бывает дольше 15 с (macOS и антивирус проверяют каждый файл Python).
                // Если сервер уже завершился, ждать нечего — сразу показываем причину.
                let deadline = Instant::now() + Duration::from_secs(90);
                let mut healthy = false;
                while !guard_bg.stopping.load(Ordering::SeqCst)
                    && Instant::now() < deadline
                    && !guard_bg.child_exited()
                {
                    if let Some((200, _)) = local_http_request(port, "GET", "/health", &token_bg, None)
                    {
                        healthy = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(40));
                }
                if healthy {
                    let ready_ms = t0.elapsed().as_millis();
                    log_line(&format!("startup_ready_ms={ready_ms} port={port}"));
                    if let Some(win) = app_bg.get_webview_window("main") {
                        let mut url_str = format!("http://127.0.0.1:{port}/studio#t={token_bg}");
                        if let Some(ref lg) = lang_override {
                            url_str.push_str(&format!("&lang={lg}"));
                        }
                        if let Some(ref tb) = tab_override {
                            url_str.push_str(&format!("&tab={tb}"));
                        }
                        if let Some(ref th) = theme_override {
                            url_str.push_str(&format!("&theme={th}"));
                        }
                        if let Ok(url) = Url::parse(&url_str) {
                            let _ = win.navigate(url);
                        }
                    }
                } else {
                    log_line("health_timeout");
                    if !guard_bg.stopping.load(Ordering::SeqCst) {
                        if let Some(win) = app_bg.get_webview_window("main") {
                            let log = app_data_dir().join("server.log").display().to_string();
                            let msg = if ru {
                                format!("Локальный сервер PADAM не запустился. Причина записана в журнал: {log}")
                            } else {
                                format!("The local PADAM server did not start. The reason is in the log: {log}")
                            };
                            let js = format!(
                                "(()=>{{const e=document.querySelector('.status');if(e){{e.textContent={};e.classList.add('error');}}}})()",
                                serde_json::Value::String(msg)
                            );
                            let _ = win.eval(&js);
                            let _ = win.show();
                        }
                    }
                }

                if auto_update_enabled() {
                    // 23.11.2026, решение владельца.
                    // Установка при запуске — только если владелец сам задал PADAM_AUTO_UPDATE_INSTALL=1;
                    // без неё по-прежнему лишь уведомление (16.12.2026, аудит Анкаа: F4 — теперь и в коде так). Версия проверяется подписью minisign из tauri.conf.json.
                    spawn_update_check(app_bg.clone(), ru, true);
                }

                let mut prev_quarantined: Option<u64> = None;
                let mut bg_ticks: u64 = 0;
                while !guard_bg.stopping.load(Ordering::SeqCst) {
                    bg_ticks = bg_ticks.wrapping_add(1);
                    if bg_ticks % 6 == 0 {
                        if let Some((200, cv_body)) = local_http_request(port, "GET", "/api/v2/code-version", &token_bg, None) {
                            if let Ok(cv_val) = serde_json::from_slice::<serde_json::Value>(&cv_body) {
                                if cv_val.get("stale").and_then(|v| v.as_bool()) == Some(true) {
                                    if guard_bg.restart_python(&app_bg, db_arg_bg.as_deref()) {
                                        if let Some(win) = app_bg.get_webview_window("main") {
                                            let _ = win.eval("window.location.reload()");
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if bg_ticks % 1200 == 0 && auto_update_enabled() {
                        spawn_update_check(app_bg.clone(), ru, true);
                    }
                    if let Some((200, body)) =
                        local_http_request(port, "GET", "/overview", &token_bg, None)
                    {
                        if let Ok(ov_val) = serde_json::from_slice::<serde_json::Value>(&body) {
                            if let Some(cmds) = ov_val.get("desktop_cmds").and_then(|v| v.as_array()) {
                                for cmd in cmds {
                                    if let Some(tab) = cmd.get("tab").and_then(|v| v.as_str()) {
                                        show_studio_window(&app_bg, Some(tab));
                                    }
                                    // 16.12.2026 (аудит): канал "eval" удалён: строка из /overview не исполняется в окне.
                                    if let Some(wcmd) = cmd.get("window_cmd").and_then(|v| v.as_str()) {
                                        match wcmd {
                                            "hide" => {
                                                if let Some(win) = app_bg.get_webview_window("main") {
                                                    save_webview_geometry(&win);
                                                    let _ = win.hide();
                                                }
                                            }
                                            "restore" => show_studio_window(&app_bg, None),
                                            "toast" => {
                                                let q_val = cmd.get("count").and_then(|v| v.as_u64()).unwrap_or(1);
                                                send_quarantine_toast(q_val, ru);
                                            }
                                            // 16.12.2026 (аудит Анкаа): F4 — команда из /overview (её ставит локальный
                                            // сервер, а не владелец кликом) только проверяет и уведомляет, не ставит.
                                            "update" => {
                                                spawn_update_check(app_bg.clone(), ru, false)
                                            }
                                            "quit" => {
                                                guard_bg.shutdown();
                                                app_bg.exit(0);
                                                return;
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(q) = extract_quarantined_count(&body) {
                            let txt = if ru {
                                format!("На проверке: {q}")
                            } else {
                                format!("Pending review: {q}")
                            };
                            let tip = if ru {
                                format!("PADAM · NOCTURNE Studio (на проверке: {q})")
                            } else {
                                format!("PADAM · NOCTURNE Studio (held: {q})")
                            };
                            let _ = review_bg.set_text(txt);
                            let _ = tray_bg.set_tooltip(Some(tip));
                            if let Some(prev) = prev_quarantined {
                                if q > prev {
                                    send_quarantine_toast(q, ru);
                                }
                            }
                            prev_quarantined = Some(q);
                        }
                    }
                    std::thread::sleep(Duration::from_millis(4000));
                }
            });

            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::Moved(_) | WindowEvent::Resized(_) => save_window_geometry(window),
            WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                save_window_geometry(window);
                let _ = window.hide();
            }
            _ => {}
        })
        .build(tauri::generate_context!())
        .expect("error building PADAM Studio desktop app")
        .run(|app_handle, event| {
            // Крестик прячет окно; на macOS его возвращает щелчок по значку в Dock.
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = event {
                show_studio_window(app_handle, None);
            }
            if let tauri::RunEvent::ExitRequested { .. } | tauri::RunEvent::Exit = event {
                remove_desktop_ipc_if_mine();
                if let Some(guard) = app_handle.try_state::<Arc<ServerGuard>>() {
                    guard.shutdown();
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_pid_roundtrip() {
        let info = BackendPidInfo {
            pid: 54016,
            port: 26324,
            version: "0.9.3".to_string(),
            started_by_pid: 1234,
        };
        let txt = serde_json::to_string(&info).unwrap();
        let parsed: BackendPidInfo = serde_json::from_str(&txt).unwrap();
        assert_eq!(parsed.pid, 54016);
        assert_eq!(parsed.port, 26324);
        assert_eq!(parsed.version, "0.9.3");
        assert_eq!(parsed.started_by_pid, 1234);
    }

    #[cfg(not(windows))]
    #[test]
    fn stale_backend_is_recognised_by_its_command() {
        assert!(is_padam_backend_command("/x/python3 -m padam.api --ui --host 127.0.0.1 --port 1"));
        assert!(!is_padam_backend_command("/usr/bin/vim padam.api"));
        assert!(is_process_alive(std::process::id()));
        assert!(!terminate_stale_padam_backend_pid(std::process::id()));
    }

    #[cfg(windows)]
    #[test]
    fn win_job_object_creates_and_drops() {
        assert_eq!(core::mem::size_of::<win_job::JobObjectExtendedLimitInfo>(), 144);
        let job = win_job::WinJobObject::create_kill_on_close();
        assert!(job.is_some());
    }
}
