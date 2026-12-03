#![windows_subsystem = "windows"]

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::ffi::{c_void, OsStr, OsString};
use std::fs;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::{Deref, DerefMut};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::AsRawSocket;
use std::path::PathBuf;
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
    ERROR_CLASS_ALREADY_EXISTS, HWND, INVALID_HANDLE_VALUE, LPARAM, LRESULT, WAIT_ABANDONED,
    WAIT_FAILED, WAIT_OBJECT_0, WPARAM,
};
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption,
    WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_DISABLE_AUTHENTICATION,
    WINHTTP_DISABLE_COOKIES, WINHTTP_DISABLE_REDIRECTS, WINHTTP_FLAG_SECURE,
    WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};
use windows_sys::Win32::Networking::WinInet::{
    InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
};
use windows_sys::Win32::Networking::WinSock::{
    setsockopt, shutdown, tcp_keepalive, WSAIoctl, SD_SEND, SIO_KEEPALIVE_VALS, SOL_SOCKET,
    SO_RCVBUF, SO_SNDBUF,
};
use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Console::{
    AttachConsole, GetConsoleMode, GetStdHandle, WriteConsoleW, ATTACH_PARENT_PROCESS,
    STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, OpenEventW, OpenMutexW, SetEvent, WaitForSingleObject,
    EVENT_MODIFY_STATE, INFINITE,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_LocalAppData, SHGetKnownFolderPath, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE,
    NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconFromResourceEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetSystemMetrics,
    MessageBoxW, MsgWaitForMultipleObjects, PeekMessageW, PostMessageW, PostQuitMessage,
    RegisterClassW, RegisterWindowMessageW, SetForegroundWindow, TrackPopupMenu, TranslateMessage,
    HICON, LR_DEFAULTCOLOR, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MF_GRAYED, MF_SEPARATOR,
    MF_STRING, PM_REMOVE, QS_ALLINPUT, SM_CXSMICON, SM_CYSMICON, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
    TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_CLOSE, WM_DESTROY, WM_ENDSESSION,
    WM_LBUTTONUP, WM_NULL, WM_QUERYENDSESSION, WM_QUIT, WM_RBUTTONUP, WM_USER, WNDCLASSW,
    WS_OVERLAPPED,
};

const REG_IE: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const REG_RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const APP_NAME: &str = "SteamUnblock";
const MUTEX_NAME: &str = "Local\\SteamUnblock_Mutex";
const STOP_EVENT_NAME: &str = "Local\\SteamUnblock_Stop";
const TRAY_ICON_BYTES: &[u8] = include_bytes!("../assets/steamunlock.ico");
const WM_TRAYICON: u32 = WM_USER + 1;

const MAX_DNS_ENTRIES: usize = 256;
const MAX_CLIENT_HELLO_BYTES: usize = 16384;
const MAX_DNS_TTL: u32 = 900;
const MAX_DNS_STALE: Duration = Duration::from_secs(1800);
const RELAY_BUF_C2S: usize = 64 * 1024;
const RELAY_BUF_S2C: usize = 256 * 1024; // stays below Windows 512 KB VirtualAlloc threshold & fits L2
const RELAY_MAX_BURST: usize = 4 * 1024 * 1024;
const LOOPBACK_SNDBUF: i32 = 1024 * 1024;
const LOOPBACK_RCVBUF: i32 = 256 * 1024;
const MAX_HEAD_POOLED_PER_THREAD: usize = 16;
const MAX_GLOBAL_HEAD_POOLED: usize = 32;
const MAX_RELAY_POOLED_PER_THREAD: usize = 8;
const MAX_GLOBAL_RELAY_POOLED: usize = 32;
const UPSTREAM_IDLE_TTL: Duration = Duration::from_secs(30);
const MAX_UPSTREAM_POOLED: usize = 32;
const READ_CHUNK_SIZE: usize = 4096;
const DIAL_STAGGER: Duration = Duration::from_millis(25);
const DOH_STAGGER: Duration = Duration::from_millis(75);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const DOH_TIMEOUT: Duration = Duration::from_secs(2);

const WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL: u32 = 133;
const WINHTTP_PROTOCOL_FLAG_HTTP2: u32 = 0x1;

const DOH_PROVIDERS: [&str; 2] = ["8.8.8.8", "1.1.1.1"];
const PREWARM_HOSTS: [&str; 16] = [
    "store.steampowered.com",
    "steamcommunity.com",
    "api.steampowered.com",
    "cdn.akamai.steamstatic.com",
    "shared.fastly.steamstatic.com",
    "store.fastly.steamstatic.com",
    "community.fastly.steamstatic.com",
    "avatars.fastly.steamstatic.com",
    "clan.fastly.steamstatic.com",
    "video.fastly.steamstatic.com",
    "shared.akamai.steamstatic.com",
    "store.akamai.steamstatic.com",
    "clientconfig.akamai.steamstatic.com",
    "media.steampowered.com",
    "checkout.steampowered.com",
    "login.steampowered.com",
];

const STEAM_DOMAINS: [&str; 9] = [
    "steampowered.com",
    "steamcommunity.com",
    "steamstatic.com",
    "steam-chat.com",
    "steamusercontent.com",
    "steamgames.com",
    "steamcontent.com",
    "steamserver.net",
    "valvesoftware.com",
];

static RESTORED: AtomicBool = AtomicBool::new(false);

struct Defer<F: FnOnce()>(Option<F>);
impl<F: FnOnce()> Drop for Defer<F> {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

struct WinPtr(*mut c_void, unsafe extern "system" fn(*mut c_void) -> i32);
unsafe impl Send for WinPtr {}
unsafe impl Sync for WinPtr {}
impl Drop for WinPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { (self.1)(self.0); }
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn data_dir() -> io::Result<PathBuf> {
    let mut raw = null_mut();
    let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, null_mut(), &mut raw) };
    if hr != 0 || raw.is_null() {
        return Err(io::Error::from_raw_os_error(hr));
    }
    let dir = unsafe {
        let len = (0..).find(|&i| *raw.add(i) == 0).unwrap();
        let dir = PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(raw, len))).join("steam-unblock");
        CoTaskMemFree(raw as *const _);
        dir
    };
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn build_pac_response(port: u16) -> Arc<[u8]> {
    let body = format!(
        "var R=/(?:^|\\.)(?:steam(?:powered|community|static|-chat|usercontent|games|content)\\.com|steamserver\\.net|valvesoftware\\.com)$/i;\
         var P=\"PROXY 127.0.0.1:{port}; DIRECT\";\
         function FindProxyForURL(u,h){{return R.test(h)?P:\"DIRECT\";}}\n"
    );
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: max-age=3600\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
    .into()
}

// --- Windows Registry, Proxy & Autostart ---

struct Reg(HKEY);
impl Drop for Reg {
    fn drop(&mut self) {
        unsafe { RegCloseKey(self.0); }
    }
}

fn reg_open(subkey: &str, sam: u32) -> io::Result<Reg> {
    let mut h = null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide(subkey).as_ptr(), 0, sam, &mut h) };
    if rc == 0 { Ok(Reg(h)) } else { Err(io::Error::from_raw_os_error(rc as i32)) }
}

fn reg_get(h: HKEY, name: &str) -> Option<(u32, Vec<u8>)> {
    let w = wide(name);
    let (mut ty, mut sz) = (0u32, 0u32);
    if unsafe { RegQueryValueExW(h, w.as_ptr(), null(), &mut ty, null_mut(), &mut sz) } != 0 || sz == 0 {
        return None;
    }
    let mut buf = vec![0u8; sz as usize];
    (unsafe { RegQueryValueExW(h, w.as_ptr(), null(), &mut ty, buf.as_mut_ptr(), &mut sz) } == 0)
        .then(|| { buf.truncate(sz as usize); (ty, buf) })
}

fn reg_get_str(h: HKEY, name: &str) -> Option<String> {
    let (_, buf) = reg_get(h, name).filter(|(t, b)| matches!(*t, REG_SZ | REG_EXPAND_SZ) && b.len() >= 2)?;
    let u16s: Vec<u16> = buf.as_chunks::<2>().0.iter().map(|&c| u16::from_ne_bytes(c)).take_while(|&c| c != 0).collect();
    String::from_utf16(&u16s).ok()
}

fn reg_set(h: HKEY, name: &str, ty: u32, data: &[u8]) -> io::Result<()> {
    let rc = unsafe { RegSetValueExW(h, wide(name).as_ptr(), 0, ty, data.as_ptr(), data.len() as u32) };
    if rc == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(rc as i32)) }
}

fn reg_set_str(h: HKEY, name: &str, val: &str) -> io::Result<()> {
    let w = wide(val);
    reg_set(h, name, REG_SZ, unsafe { std::slice::from_raw_parts(w.as_ptr() as _, w.len() * 2) })
}

fn reg_del(h: HKEY, name: &str) {
    unsafe { RegDeleteValueW(h, wide(name).as_ptr()); }
}

#[derive(Default, Debug, PartialEq, Eq)]
struct ProxyBackup {
    auto_config_url: Option<String>,
    proxy_enable: Option<u32>,
    proxy_server: Option<String>,
    proxy_override: Option<String>,
}

fn is_safe_restored_pac_url(url: &str) -> bool {
    let l = url.trim().to_ascii_lowercase();
    let own = (l.starts_with("http://127.0.0.1:") || l.starts_with("http://localhost:")) && l.ends_with(".pac");
    !own && (l.starts_with("http://") || l.starts_with("https://")) && !l.bytes().any(|b| b.is_ascii_control() || b == b' ')
}

fn serialize_proxy_backup(b: &ProxyBackup) -> String {
    let en = b.proxy_enable.map(|e| e.to_string());
    let mut out = String::new();
    for (k, v) in [
        ("AutoConfigURL", b.auto_config_url.as_deref()),
        ("ProxyServer", b.proxy_server.as_deref()),
        ("ProxyOverride", b.proxy_override.as_deref()),
        ("ProxyEnable", en.as_deref()),
    ] {
        if let Some(s) = v.filter(|s| !s.contains(['\r', '\n'])) {
            out.push_str(&format!("{k}={s}\n"));
        }
    }
    out
}

fn deserialize_proxy_backup(raw: &str) -> ProxyBackup {
    let mut b = ProxyBackup::default();
    let no_ctrl = |v: &str| !v.bytes().any(|c| c.is_ascii_control());
    for line in raw.lines() {
        match line.split_once('=') {
            Some(("AutoConfigURL", v)) if is_safe_restored_pac_url(v) => b.auto_config_url = Some(v.into()),
            Some(("ProxyEnable", v)) => b.proxy_enable = v.trim().parse().ok(),
            Some(("ProxyServer", v)) if no_ctrl(v) => b.proxy_server = Some(v.into()),
            Some(("ProxyOverride", v)) if no_ctrl(v) => b.proxy_override = Some(v.into()),
            _ => {}
        }
    }
    b
}

fn notify_wininet() {
    unsafe {
        InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null(), 0);
        InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null(), 0);
    }
}

fn enable_pac_proxy(port: u16, pac_path: &str) -> io::Result<()> {
    let key = reg_open(REG_IE, KEY_READ | KEY_WRITE)?;
    let dir = data_dir()?;
    let backup_file = dir.join("orig_proxy.txt");
    if !backup_file.exists() && !dir.join("orig_pac.txt").exists() {
        let backup = ProxyBackup {
            auto_config_url: reg_get_str(key.0, "AutoConfigURL").filter(|v| is_safe_restored_pac_url(v)),
            proxy_enable: reg_get(key.0, "ProxyEnable").filter(|(t, _)| *t == REG_DWORD).and_then(|(_, b)| b.try_into().ok().map(u32::from_ne_bytes)),
            proxy_server: reg_get_str(key.0, "ProxyServer"),
            proxy_override: reg_get_str(key.0, "ProxyOverride"),
        };
        fs::write(&backup_file, serialize_proxy_backup(&backup))?;
    }
    reg_set_str(key.0, "AutoConfigURL", &format!("http://127.0.0.1:{port}{pac_path}"))?;
    reg_set(key.0, "ProxyEnable", REG_DWORD, &0u32.to_ne_bytes())?;
    reg_del(key.0, "ProxyServer");
    RESTORED.store(false, Ordering::SeqCst);
    notify_wininet();
    Ok(())
}

fn restore_proxy() {
    if RESTORED.swap(true, Ordering::SeqCst) {
        return;
    }
    let read_rm = |p: PathBuf| {
        let s = fs::read_to_string(&p).ok()?;
        let _ = fs::remove_file(&p);
        Some(s)
    };
    let backup = data_dir()
        .ok()
        .and_then(|dir| {
            if let Some(raw) = read_rm(dir.join("orig_proxy.txt")) {
                return Some(deserialize_proxy_backup(&raw));
            }
            let u = read_rm(dir.join("orig_pac.txt"))?.trim().to_string();
            Some(ProxyBackup { auto_config_url: is_safe_restored_pac_url(&u).then_some(u), ..Default::default() })
        })
        .unwrap_or_default();

    if let Ok(key) = reg_open(REG_IE, KEY_WRITE) {
        for (name, val) in [
            ("AutoConfigURL", backup.auto_config_url.as_deref()),
            ("ProxyServer", backup.proxy_server.as_deref()),
            ("ProxyOverride", backup.proxy_override.as_deref()),
        ] {
            if let Some(v) = val { let _ = reg_set_str(key.0, name, v); } else { reg_del(key.0, name); }
        }
        if let Some(en) = backup.proxy_enable {
            let _ = reg_set(key.0, "ProxyEnable", REG_DWORD, &en.to_ne_bytes());
        } else {
            reg_del(key.0, "ProxyEnable");
        }
    }
    notify_wininet();
}

fn signal_stop() -> bool {
    unsafe {
        let ev = WinPtr(OpenEventW(EVENT_MODIFY_STATE, 0, wide(STOP_EVENT_NAME).as_ptr()), CloseHandle);
        !ev.0.is_null() && SetEvent(ev.0) != 0
    }
}

fn stop_running_and_wait() {
    let signaled = signal_stop();
    unsafe {
        let m = WinPtr(OpenMutexW(0x0010_0000, 0, wide(MUTEX_NAME).as_ptr()), CloseHandle);
        if !m.0.is_null() {
            let w = WaitForSingleObject(m.0, 10_000);
            if w == WAIT_OBJECT_0 || w == WAIT_ABANDONED || signaled {
                thread::sleep(Duration::from_millis(50));
            }
        } else if signaled {
            thread::sleep(Duration::from_millis(100));
        }
    }
}

fn install_autostart() -> io::Result<()> {
    let src = std::env::current_exe()?;
    let dst = data_dir()?.join("steam-unblock.exe");
    stop_running_and_wait();

    let norm = |p: &PathBuf| fs::canonicalize(p).unwrap_or_else(|_| p.clone()).to_string_lossy().to_ascii_lowercase();
    if norm(&src) != norm(&dst) {
        for attempt in 0..20 {
            match fs::copy(&src, &dst) {
                Ok(_) => break,
                Err(e) if attempt < 19 && e.raw_os_error() == Some(32) => thread::sleep(Duration::from_millis(50)),
                Err(e) => return Err(e),
            }
        }
    }
    let key = reg_open(REG_RUN, KEY_WRITE)?;
    reg_set_str(key.0, APP_NAME, &format!("\"{}\"", dst.display()))?;
    Command::new(&dst).spawn()?;
    Ok(())
}

fn uninstall_autostart() {
    stop_running_and_wait();
    if let Ok(key) = reg_open(REG_RUN, KEY_WRITE) {
        reg_del(key.0, APP_NAME);
    }
    restore_proxy();
}

// --- Hidden Window & System Tray Icon ---

#[derive(Clone, Copy)]
struct TrayState {
    hwnd: HWND,
    hicon: HICON,
    port: u16,
    taskbar_created_msg: u32,
}

thread_local! {
    static TRAY_STATE: Cell<Option<TrayState>> = const { Cell::new(None) };
}

fn select_best_ico_entry(ico: &[u8], cx: i32, cy: i32) -> Option<(usize, usize)> {
    let count = u16::from_le_bytes(ico.get(4..6)?.try_into().ok()?) as usize;
    let dim = |b: u8| if b == 0 { 256 } else { b as i32 };
    (0..count)
        .filter_map(|i| {
            let e = ico.get(6 + i * 16..22 + i * 16)?;
            let (w, h) = (dim(e[0]), dim(e[1]));
            let bpp = u16::from_le_bytes([e[6], e[7]]);
            let size = u32::from_le_bytes(e[8..12].try_into().ok()?) as usize;
            let off = u32::from_le_bytes(e[12..16].try_into().ok()?) as usize;
            off.checked_add(size).filter(|&end| end <= ico.len())?;
            let key = if w >= cx && h >= cy { (1u8, -w, -h, bpp) } else { (0u8, w, h, bpp) };
            Some((key, off, size))
        })
        .max_by_key(|&(k, _, _)| k)
        .map(|(_, off, size)| (off, size))
}

fn load_tray_icon() -> HICON {
    let (cx, cy) = unsafe { (GetSystemMetrics(SM_CXSMICON).max(16), GetSystemMetrics(SM_CYSMICON).max(16)) };
    select_best_ico_entry(TRAY_ICON_BYTES, cx, cy).map_or(null_mut(), |(off, size)| unsafe {
        CreateIconFromResourceEx(TRAY_ICON_BYTES[off..].as_ptr(), size as u32, 1, 0x0003_0000, cx, cy, LR_DEFAULTCOLOR)
    })
}

fn notify_tray(state: TrayState, cmd: u32) {
    let mut nid = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: state.hwnd,
        uID: 1,
        ..unsafe { zeroed() }
    };
    if cmd == NIM_ADD {
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAYICON;
        nid.hIcon = state.hicon;
        let tip = format!("Steam Unblock (127.0.0.1:{})", state.port);
        for (dst, src) in nid.szTip[..127].iter_mut().zip(OsStr::new(&tip).encode_wide()) {
            *dst = src;
        }
    }
    unsafe { Shell_NotifyIconW(cmd, &nid); }
}

fn show_tray_menu(hwnd: HWND, port: u16) {
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, wide(&format!("Steam Unblock (127.0.0.1:{port})")).as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        AppendMenuW(menu, MF_STRING, 1, wide("Exit").as_ptr());

        let mut pt = zeroed();
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_BOTTOMALIGN | TPM_LEFTALIGN | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            0,
            hwnd,
            null(),
        );
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);

        if cmd == 1 {
            PostQuitMessage(0);
        }
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let state = TRAY_STATE.with(Cell::get);
    if msg == WM_TRAYICON {
        if matches!(lparam as u32, WM_RBUTTONUP | WM_LBUTTONUP) {
            if let Some(st) = state {
                show_tray_menu(hwnd, st.port);
            }
        }
        return 0;
    }
    if let Some(st) = state.filter(|s| s.taskbar_created_msg != 0 && msg == s.taskbar_created_msg) {
        notify_tray(st, NIM_ADD);
        return 0;
    }
    match msg {
        WM_QUERYENDSESSION => 1,
        WM_ENDSESSION if wparam != 0 => {
            if let Some(st) = state { notify_tray(st, NIM_DELETE); }
            restore_proxy();
            PostQuitMessage(0);
            0
        }
        WM_CLOSE | WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn wait_for_shutdown(stop_event: *mut c_void, port: u16) {
    unsafe {
        let hinst = GetModuleHandleW(null());
        let cls = wide("SteamUnblockHiddenWnd");
        let wc = WNDCLASSW { lpfnWndProc: Some(wnd_proc), hInstance: hinst, lpszClassName: cls.as_ptr(), ..zeroed() };
        if RegisterClassW(&wc) == 0 && GetLastError() != ERROR_CLASS_ALREADY_EXISTS {
            return;
        }
        let taskbar_created_msg = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
        let hwnd = CreateWindowExW(0, cls.as_ptr(), cls.as_ptr(), WS_OVERLAPPED, 0, 0, 0, 0, null_mut(), null_mut(), hinst, null());
        if hwnd.is_null() {
            return;
        }
        let state = TrayState { hwnd, hicon: load_tray_icon(), port, taskbar_created_msg };
        TRAY_STATE.with(|c| c.set(Some(state)));
        let _tray = Defer(Some(|| {
            if let Some(st) = TRAY_STATE.with(Cell::take) {
                notify_tray(st, NIM_DELETE);
                if !st.hicon.is_null() { DestroyIcon(st.hicon); }
                DestroyWindow(st.hwnd);
            }
        }));
        notify_tray(state, NIM_ADD);

        let mut msg = zeroed();
        loop {
            while PeekMessageW(&mut msg, null_mut(), 0, 0, PM_REMOVE) != 0 {
                if msg.message == WM_QUIT {
                    return;
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            let w = MsgWaitForMultipleObjects(1, &stop_event, 0, INFINITE, QS_ALLINPUT);
            if w == WAIT_OBJECT_0 || w == WAIT_FAILED {
                break;
            }
        }
    }
}

// --- Domain, Port & Global IP Validation ---

fn is_valid_hostname(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn normalize_and_validate_steam_host(raw: &str) -> Option<Cow<'_, str>> {
    let host: Cow<'_, str> = if raw.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(raw.to_ascii_lowercase())
    } else {
        Cow::Borrowed(raw)
    };
    (is_valid_hostname(&host)
        && STEAM_DOMAINS.iter().any(|&d| *host == *d || host.strip_suffix(d).is_some_and(|p| p.ends_with('.'))))
    .then_some(host)
}

fn split_host_port_strict(hp: &str, default_port: u16) -> Option<(&str, u16)> {
    if hp.is_empty() || hp.contains(['[', ']']) {
        return None;
    }
    match hp.split_once(':') {
        Some((h, p)) if !h.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            p.parse::<u16>().ok().filter(|&n| n != 0).map(|n| (h, n))
        }
        Some(_) => None,
        None => Some((hp, default_port)),
    }
}

fn is_global_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || ip.is_private()
        || (a == 100 && (64..=127).contains(&b))
        || ip.is_loopback()
        || ip.is_link_local()
        || (a == 192 && b == 0 && c == 0)
        || ip.is_documentation()
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || ip.is_multicast()
        || a >= 240)
}

// --- Async DoH, Single-Flight & LRU Cache ---

static DNS_TICK: AtomicU64 = AtomicU64::new(0);
static DOH_PRIMARY_FAILS: AtomicUsize = AtomicUsize::new(0);
static DOH_QUERY_SEQ: AtomicUsize = AtomicUsize::new(0);

type DnsResolveResult = (Arc<[Ipv4Addr]>, Option<Arc<AtomicU32>>);

fn record_rtt_atomic(cell: &AtomicU32, sample_ms: u32) {
    let sample = sample_ms.max(1);
    let prev = cell.load(Ordering::Relaxed);
    let next = if prev == 0 { sample } else { (prev * 3 + sample) / 4 };
    cell.store(next, Ordering::Relaxed);
}

struct DnsEntry {
    ips: Arc<[Ipv4Addr]>,
    exp: Instant,
    used: AtomicU64,
    refreshing: AtomicBool,
    rtt_ms: Arc<AtomicU32>,
}

#[derive(Default)]
struct DnsCache {
    entries: HashMap<String, DnsEntry>,
}

impl DnsCache {
    fn get_swr(&self, host: &str, now: Instant) -> Option<(Arc<[Ipv4Addr]>, bool, Arc<AtomicU32>)> {
        let e = self.entries.get(host)?;
        let trigger_refresh = if now < e.exp {
            false
        } else if now < e.exp + MAX_DNS_STALE {
            !e.refreshing.swap(true, Ordering::AcqRel)
        } else {
            return None;
        };
        let tick = DNS_TICK.fetch_add(1, Ordering::Relaxed) + 1;
        e.used.store(tick, Ordering::Relaxed);
        Some((e.ips.clone(), trigger_refresh, e.rtt_ms.clone()))
    }

    fn promote_ip(&mut self, host: &str, winner: Ipv4Addr) {
        if let Some(e) = self.entries.get_mut(host) {
            if let Some(pos) = e.ips.iter().position(|&ip| ip == winner) {
                if pos > 0 {
                    let mut v = e.ips.to_vec();
                    v.swap(0, pos);
                    e.ips = v.into();
                }
            }
        }
    }

    fn insert(
        &mut self,
        host: String,
        ips: impl Into<Arc<[Ipv4Addr]>>,
        ttl_secs: u32,
        now: Instant,
    ) -> Option<Arc<AtomicU32>> {
        let mut ips = ips.into();
        if ips.is_empty() {
            return None;
        }
        let rtt_ms = if let Some(prev) = self.entries.get(&host) {
            if let Some(&preferred) = prev.ips.first() {
                if let Some(pos) = ips.iter().position(|&ip| ip == preferred) {
                    if pos > 0 {
                        let mut v = ips.to_vec();
                        v.swap(0, pos);
                        ips = v.into();
                    }
                }
            }
            prev.rtt_ms.clone()
        } else {
            Arc::new(AtomicU32::new(0))
        };
        if self.entries.len() >= MAX_DNS_ENTRIES {
            self.entries.retain(|_, e| e.exp + MAX_DNS_STALE > now);
            while self.entries.len() >= MAX_DNS_ENTRIES {
                let k = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.used.load(Ordering::Relaxed))
                    .unwrap()
                    .0
                    .clone();
                self.entries.remove(&k);
            }
        }
        let tick = DNS_TICK.fetch_add(1, Ordering::Relaxed) + 1;
        let ttl = Duration::from_secs(ttl_secs.clamp(60, MAX_DNS_TTL) as u64);
        self.entries.insert(
            host,
            DnsEntry {
                ips,
                exp: now + ttl,
                used: AtomicU64::new(tick),
                refreshing: AtomicBool::new(false),
                rtt_ms: rtt_ms.clone(),
            },
        );
        Some(rtt_ms)
    }
}

struct DohClient {
    conns: [WinPtr; 2], // Drop children before parent session
    _session: WinPtr,
}

static DNS_CACHE: OnceLock<RwLock<DnsCache>> = OnceLock::new();
static IN_FLIGHT_DNS: Mutex<BTreeMap<String, watch::Receiver<Option<DnsResolveResult>>>> =
    Mutex::new(BTreeMap::new());
static DOH_CLIENT: OnceLock<Option<DohClient>> = OnceLock::new();

fn dns_cache() -> &'static RwLock<DnsCache> {
    DNS_CACHE.get_or_init(|| RwLock::new(DnsCache::default()))
}

fn doh_client() -> Option<&'static DohClient> {
    DOH_CLIENT
        .get_or_init(|| unsafe {
            let s = WinHttpOpen(null(), WINHTTP_ACCESS_TYPE_NO_PROXY, null(), null(), 0);
            if s.is_null() {
                return None;
            }
            WinHttpSetTimeouts(s, 500, 800, 800, 1200);
            let h2 = WINHTTP_PROTOCOL_FLAG_HTTP2;
            WinHttpSetOption(s, WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, &h2 as *const _ as _, 4);
            let session = WinPtr(s, WinHttpCloseHandle);
            let c0 = WinPtr(WinHttpConnect(session.0, wide(DOH_PROVIDERS[0]).as_ptr(), 443, 0), WinHttpCloseHandle);
            let c1 = WinPtr(WinHttpConnect(session.0, wide(DOH_PROVIDERS[1]).as_ptr(), 443, 0), WinHttpCloseHandle);
            if c0.0.is_null() && c1.0.is_null() {
                return None;
            }
            Some(DohClient { conns: [c0, c1], _session: session })
        })
        .as_ref()
}

fn build_dns_query(host: &str) -> Option<Vec<u8>> {
    if !is_valid_hostname(host) {
        return None;
    }
    let mut pkt = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in host.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.extend_from_slice(&[0, 0, 1, 0, 1]);
    Some(pkt)
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    for _ in 0..=128 {
        let len = *pkt.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            pkt.get(pos + 1)?;
            return Some(pos + 2);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        pos = pos.checked_add(1 + len as usize).filter(|&p| p <= pkt.len())?;
    }
    None
}

fn parse_dns_response(pkt: &[u8]) -> Option<(Vec<Ipv4Addr>, u32)> {
    if pkt.len() < 12 || (pkt[2] & 0xFA) != 0x80 || (pkt[3] & 0x0F) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?.checked_add(4).filter(|&p| p <= pkt.len())?;
    }
    let mut ips = Vec::new();
    let mut min_ttl = MAX_DNS_TTL;
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        let h = pkt.get(pos..pos + 10)?;
        let ttl = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
        let rdlen = u16::from_be_bytes([h[8], h[9]]) as usize;
        pos += 10;
        let rdata = pkt.get(pos..pos.checked_add(rdlen)?)?;
        if h[..4] == [0, 1, 0, 1] && rdlen == 4 {
            let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
            if is_global_ipv4(ip) && !ips.contains(&ip) {
                ips.push(ip);
                min_ttl = min_ttl.min(ttl);
            }
        }
        pos += rdlen;
    }
    (!ips.is_empty()).then_some((ips, min_ttl))
}

fn query_doh_provider(provider_idx: usize, query_pkt: &[u8]) -> Option<(Vec<Ipv4Addr>, u32)> {
    let conn = doh_client()?.conns.get(provider_idx)?;
    if conn.0.is_null() {
        return None;
    }
    static POST_W: OnceLock<Vec<u16>> = OnceLock::new();
    static PATH_W: OnceLock<Vec<u16>> = OnceLock::new();
    static HDRS_W: OnceLock<Vec<u16>> = OnceLock::new();
    let post = POST_W.get_or_init(|| wide("POST"));
    let path = PATH_W.get_or_init(|| wide("/dns-query"));
    let hdrs = HDRS_W.get_or_init(|| wide("Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n"));

    unsafe {
        let req = WinPtr(
            WinHttpOpenRequest(conn.0, post.as_ptr(), path.as_ptr(), null(), null(), null(), WINHTTP_FLAG_SECURE),
            WinHttpCloseHandle,
        );
        if req.0.is_null() {
            return None;
        }
        let disable = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
        WinHttpSetOption(req.0, WINHTTP_OPTION_DISABLE_FEATURE, &disable as *const _ as _, 4);
        let (mut status, mut sz) = (0u32, 4u32);
        if WinHttpSendRequest(req.0, hdrs.as_ptr(), u32::MAX, query_pkt.as_ptr() as _, query_pkt.len() as u32, query_pkt.len() as u32, 0) == 0
            || WinHttpReceiveResponse(req.0, null_mut()) == 0
            || WinHttpQueryHeaders(req.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, null(), &mut status as *mut _ as _, &mut sz, null_mut()) == 0
            || status != 200
        {
            return None;
        }
        let mut buf = [0u8; 2048];
        let mut total = 0usize;
        let mut overflow: Option<Vec<u8>> = None;
        loop {
            let mut read = 0u32;
            let dst = match overflow.as_mut() {
                None if total < buf.len() => &mut buf[total..],
                None => {
                    overflow = Some(buf.to_vec());
                    &mut buf[..]
                }
                Some(_) => &mut buf[..],
            };
            if WinHttpReadData(req.0, dst.as_mut_ptr() as _, dst.len() as u32, &mut read) == 0 {
                return None;
            }
            if read == 0 {
                break;
            }
            let n = read as usize;
            match overflow.as_mut() {
                None => total += n,
                Some(body) => {
                    if body.len() + n > 65536 {
                        return None;
                    }
                    body.extend_from_slice(&buf[..n]);
                }
            }
        }
        match overflow {
            Some(ref body) => parse_dns_response(body),
            None => parse_dns_response(&buf[..total]),
        }
    }
}

async fn resolve_host_live(key: String) -> DnsResolveResult {
    let role = {
        let mut map = IN_FLIGHT_DNS.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(&key) {
            Some(rx) => Err(rx.clone()),
            None => {
                let (tx, rx) = watch::channel(None);
                map.insert(key.clone(), rx);
                Ok(tx)
            }
        }
    };
    let tx = match role {
        Err(mut rx) => {
            return rx
                .wait_for(Option::is_some)
                .await
                .ok()
                .and_then(|v| v.clone())
                .unwrap_or_else(|| (Arc::from([]), None));
        }
        Ok(tx) => tx,
    };
    let cleanup_key = key.clone();
    let _in_flight = Defer(Some(|| {
        if let Ok(mut map) = IN_FLIGHT_DNS.lock() {
            map.remove(&cleanup_key);
        }
    }));

    if let Some(q) = build_dns_query(&key) {
        let q: Arc<[u8]> = q.into();
        let fails = DOH_PRIMARY_FAILS.load(Ordering::Relaxed);
        let seq = DOH_QUERY_SEQ.fetch_add(1, Ordering::Relaxed);
        let primary = if fails >= 3 && seq % 16 != 0 { 1 } else { 0 };
        let backup = 1 - primary;

        let spawn_doh = |race: &mut JoinSet<_>, idx: usize, q: Arc<[u8]>| {
            race.spawn(async move {
                let res = timeout(
                    DOH_TIMEOUT,
                    tokio::task::spawn_blocking(move || query_doh_provider(idx, &q)),
                )
                .await
                .ok()
                .and_then(|r| r.ok())
                .flatten();
                (idx, res)
            });
        };

        let mut race = JoinSet::new();
        spawn_doh(&mut race, primary, q.clone());
        let mut backup_launched = false;

        loop {
            tokio::select! {
                biased;
                res = race.join_next() => match res {
                    Some(Ok((idx, Some((ips, ttl))))) => {
                        if idx == 0 {
                            DOH_PRIMARY_FAILS.store(0, Ordering::Relaxed);
                        }
                        let ips: Arc<[Ipv4Addr]> = ips.into();
                        let rtt = dns_cache()
                            .write()
                            .ok()
                            .and_then(|mut c| c.insert(key, ips.clone(), ttl, Instant::now()));
                        let out = (ips, rtt);
                        let _ = tx.send(Some(out.clone()));
                        return out;
                    }
                    Some(Ok((idx, None))) => {
                        if idx == 0 {
                            DOH_PRIMARY_FAILS.fetch_add(1, Ordering::Relaxed);
                        }
                        if !backup_launched {
                            backup_launched = true;
                            spawn_doh(&mut race, backup, q.clone());
                        } else if race.is_empty() {
                            break;
                        }
                    }
                    Some(Err(_)) => {
                        if !backup_launched {
                            backup_launched = true;
                            spawn_doh(&mut race, backup, q.clone());
                        } else if race.is_empty() {
                            break;
                        }
                    }
                    None => break,
                },
                _ = sleep(DOH_STAGGER), if !backup_launched => {
                    backup_launched = true;
                    spawn_doh(&mut race, backup, q.clone());
                }
            }
        }
    }

    let mut ips = Vec::new();
    if let Ok(Ok(addrs)) = timeout(DOH_TIMEOUT, tokio::net::lookup_host((key.as_str(), 0))).await {
        for a in addrs {
            if let SocketAddr::V4(v) = a {
                if is_global_ipv4(*v.ip()) && !ips.contains(v.ip()) {
                    ips.push(*v.ip());
                }
            }
        }
    }
    let ips: Arc<[Ipv4Addr]> = ips.into();
    let rtt = if !ips.is_empty() {
        dns_cache()
            .write()
            .ok()
            .and_then(|mut c| c.insert(key, ips.clone(), 60, Instant::now()))
    } else {
        None
    };
    let out = (ips, rtt);
    let _ = tx.send(Some(out.clone()));
    out
}

async fn resolve_validated_host_with_rtt(key: &str, bypass_cache: bool) -> DnsResolveResult {
    if bypass_cache {
        if let Ok(mut cache) = dns_cache().write() {
            cache.entries.remove(key);
        }
    } else if let Ok(cache) = dns_cache().read() {
        if let Some((ips, trigger_refresh, rtt_cell)) = cache.get_swr(key, Instant::now()) {
            if trigger_refresh {
                let bg_key = key.to_owned();
                tokio::spawn(async move {
                    let (refreshed, _) = resolve_host_live(bg_key.clone()).await;
                    if refreshed.is_empty() {
                        if let Ok(c) = dns_cache().read() {
                            if let Some(e) = c.entries.get(&bg_key) {
                                e.refreshing.store(false, Ordering::Release);
                            }
                        }
                    }
                });
            }
            return (ips, Some(rtt_cell));
        }
    }
    resolve_host_live(key.to_owned()).await
}

async fn resolve_validated_host(key: &str, bypass_cache: bool) -> Arc<[Ipv4Addr]> {
    resolve_validated_host_with_rtt(key, bypass_cache).await.0
}

#[allow(dead_code)]
async fn resolve_host(host: &str, bypass_cache: bool) -> Arc<[Ipv4Addr]> {
    let owned;
    let key = if host.bytes().any(|b| b.is_ascii_uppercase()) {
        owned = host.to_ascii_lowercase();
        owned.as_str()
    } else {
        host
    };
    if !is_valid_hostname(key) || key.parse::<Ipv4Addr>().is_ok() {
        return Arc::from([]);
    }
    resolve_validated_host(key, bypass_cache).await
}

fn configure_listener(listener: &TcpListener) {
    let sock = listener.as_raw_socket() as _;
    unsafe {
        setsockopt(sock, SOL_SOCKET as i32, SO_SNDBUF as i32, &LOOPBACK_SNDBUF as *const i32 as _, size_of::<i32>() as i32);
        setsockopt(sock, SOL_SOCKET as i32, SO_RCVBUF as i32, &LOOPBACK_RCVBUF as *const i32 as _, size_of::<i32>() as i32);
    }
}

fn configure_client(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
}

fn configure_upstream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let ka = tcp_keepalive { onoff: 1, keepalivetime: 30_000, keepaliveinterval: 10_000 };
    let mut bytes = 0u32;
    unsafe {
        WSAIoctl(
            stream.as_raw_socket() as _,
            SIO_KEEPALIVE_VALS,
            &ka as *const _ as _,
            size_of::<tcp_keepalive>() as u32,
            null_mut(),
            0,
            &mut bytes,
            null_mut(),
            None,
        );
    }
}

async fn dial_staggered_with(
    ips: &[Ipv4Addr],
    port: u16,
    stagger: Duration,
    race_first_pair: bool,
) -> Option<(TcpStream, Ipv4Addr, u32)> {
    let (&first, tail) = ips.split_first()?;
    let dial_one = |ip: Ipv4Addr| async move {
        let start = Instant::now();
        let s = timeout(Duration::from_secs(3), TcpStream::connect((ip, port)))
            .await
            .ok()?
            .ok()?;
        let rtt_ms = start.elapsed().as_millis().min(u32::MAX as u128) as u32;
        Some((s, ip, rtt_ms))
    };

    if tail.is_empty() {
        let (stream, ip, rtt) = dial_one(first).await?;
        configure_upstream(&stream);
        return Some((stream, ip, rtt));
    }

    let first_fut = dial_one(first);
    tokio::pin!(first_fut);

    let first_done = if race_first_pair {
        false
    } else {
        tokio::select! {
            biased;
            res = &mut first_fut => {
                if let Some((stream, ip, rtt)) = res {
                    configure_upstream(&stream);
                    return Some((stream, ip, rtt));
                }
                true
            }
            _ = sleep(stagger) => false,
        }
    };

    let mut set = JoinSet::new();
    let mut rest = tail.iter().copied();
    let mut first_pending = !first_done;

    loop {
        if let Some(ip) = rest.next() {
            set.spawn(dial_one(ip));
        } else if set.is_empty() && !first_pending {
            return None;
        }
        tokio::select! {
            biased;
            res = &mut first_fut, if first_pending => {
                first_pending = false;
                if let Some((stream, ip, rtt)) = res {
                    configure_upstream(&stream);
                    return Some((stream, ip, rtt));
                }
            }
            Some(res) = set.join_next(), if !set.is_empty() => {
                if let Ok(Some((stream, ip, rtt))) = res {
                    configure_upstream(&stream);
                    return Some((stream, ip, rtt));
                }
            }
            _ = sleep(stagger), if rest.len() > 0 => {}
        }
    }
}

async fn connect_upstream(host: &str, port: u16) -> Option<TcpStream> {
    let (first_ips, rtt_cell) = resolve_validated_host_with_rtt(host, false).await;
    let rtt_ms = rtt_cell.as_ref().map_or(0, |a| a.load(Ordering::Relaxed));
    let stagger = if rtt_ms == 0 {
        DIAL_STAGGER
    } else {
        Duration::from_millis((rtt_ms as u64 * 3 / 2 + 15).clamp(25, 200))
    };

    if let Some((s, ip, winner_rtt)) = dial_staggered_with(&first_ips, port, stagger, rtt_ms == 0).await {
        if let Some(cell) = &rtt_cell {
            record_rtt_atomic(cell, winner_rtt);
        }
        if first_ips.first() != Some(&ip) {
            if let Ok(mut cache) = dns_cache().write() {
                cache.promote_ip(host, ip);
            }
        }
        return Some(s);
    }

    let (fresh_ips, fresh_rtt) = resolve_validated_host_with_rtt(host, true).await;
    let retry_ips: Vec<_> = fresh_ips
        .iter()
        .copied()
        .filter(|ip| !first_ips.contains(ip))
        .collect();
    let (s, ip, winner_rtt) = dial_staggered_with(&retry_ips, port, DIAL_STAGGER, true).await?;
    if let Some(cell) = &fresh_rtt {
        record_rtt_atomic(cell, winner_rtt);
    }
    if fresh_ips.first() != Some(&ip) {
        if let Ok(mut cache) = dns_cache().write() {
            cache.promote_ip(host, ip);
        }
    }
    Some(s)
}

// --- Async SplitProxy Core ---

enum ParsedRequest<'a> {
    ServePac,
    Connect { host: Cow<'a, str>, port: u16 },
    PlainHttp { host: Cow<'a, str>, port: u16, rewritten_head: Vec<u8>, content_length: u64 },
    ErrorResponse(&'static [u8]),
}

struct PlainHttpMeta {
    is_head: bool,
    client_keep_alive: bool,
}

const HTTP_400: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_403: &[u8] = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_404: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_501: &[u8] = b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_502: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

fn validate_steam_target<'a>(hp: &'a str, expected_port: u16) -> Result<Cow<'a, str>, &'static [u8]> {
    let (raw_host, port) = split_host_port_strict(hp, expected_port).ok_or(HTTP_400)?;
    normalize_and_validate_steam_host(raw_host)
        .filter(|_| port == expected_port)
        .ok_or(HTTP_403)
}

fn parse_http_request_with_meta<'a>(head: &'a str, pac_path: &str) -> (ParsedRequest<'a>, PlainHttpMeta) {
    let mut meta = PlainHttpMeta { is_head: false, client_keep_alive: false };
    let res = (|| -> Result<ParsedRequest<'a>, &'static [u8]> {
        let mut lines = head.split("\r\n");
        let mut parts = lines.next().ok_or(HTTP_400)?.split_whitespace();
        let (method, target, version) = (
            parts.next().ok_or(HTTP_400)?,
            parts.next().ok_or(HTTP_400)?,
            parts.next().ok_or(HTTP_400)?,
        );
        if parts.next().is_some() || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
            return Err(HTTP_400);
        }
        if method.eq_ignore_ascii_case("GET") && target == pac_path {
            return Ok(ParsedRequest::ServePac);
        }
        if method.eq_ignore_ascii_case("CONNECT") {
            return Ok(ParsedRequest::Connect { host: validate_steam_target(target, 443)?, port: 443 });
        }
        if !method.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(HTTP_400);
        }
        if target.starts_with('/') {
            return Err(HTTP_404);
        }
        let (_, after_scheme) = target
            .split_at_checked(7)
            .filter(|(s, _)| s.eq_ignore_ascii_case("http://"))
            .ok_or(HTTP_400)?;
        let without_frag = after_scheme.split_once('#').map_or(after_scheme, |(a, _)| a);
        let (authority, suffix) = without_frag.split_at(without_frag.find(['/', '?']).unwrap_or(without_frag.len()));
        if authority.contains('@') {
            return Err(HTTP_400);
        }
        let host = validate_steam_target(authority, 80)?;

        let (mut raw_headers, mut conn_tokens, mut content_length, mut has_te) = (Vec::new(), Vec::new(), None, false);
        for line in lines {
            if line.contains(['\r', '\n']) {
                return Err(HTTP_400);
            }
            let (name, val) = line.split_once(':').ok_or(HTTP_400)?;
            if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
                return Err(HTTP_400);
            }
            let val_trim = val.trim();
            if name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("proxy-connection") {
                conn_tokens.extend(val_trim.split(',').map(str::trim).filter(|t| !t.is_empty()));
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = Some(
                    val_trim
                        .parse::<u64>()
                        .ok()
                        .filter(|_| content_length.is_none() && val_trim.bytes().all(|b| b.is_ascii_digit()))
                        .ok_or(HTTP_400)?,
                );
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                has_te = true;
            } else if name.eq_ignore_ascii_case("host") {
                let (hh, hp) = split_host_port_strict(val_trim, 80).ok_or(HTTP_400)?;
                if hp != 80 || !hh.eq_ignore_ascii_case(&host) {
                    return Err(HTTP_400);
                }
            }
            raw_headers.push((name, val_trim));
        }
        if has_te {
            return Err(if content_length.is_some() { HTTP_400 } else { HTTP_501 });
        }

        meta.is_head = method == "HEAD";
        meta.client_keep_alive = if version == "HTTP/1.1" {
            !conn_tokens.iter().any(|t| t.eq_ignore_ascii_case("close"))
        } else {
            conn_tokens.iter().any(|t| t.eq_ignore_ascii_case("keep-alive"))
        };

        const HOP_BY_HOP: [&str; 9] = [
            "host", "connection", "proxy-connection", "keep-alive",
            "proxy-authenticate", "proxy-authorization", "te", "trailer", "upgrade",
        ];
        let mut rewritten = Vec::with_capacity(head.len() + 64);
        rewritten.extend_from_slice(method.as_bytes());
        rewritten.push(b' ');
        if suffix.is_empty() || suffix.starts_with('?') {
            rewritten.push(b'/');
        }
        rewritten.extend_from_slice(suffix.as_bytes());
        rewritten.push(b' ');
        rewritten.extend_from_slice(version.as_bytes());
        rewritten.extend_from_slice(b"\r\nHost: ");
        rewritten.extend_from_slice(host.as_bytes());
        rewritten.extend_from_slice(b"\r\nConnection: keep-alive\r\n");

        for (name, val) in raw_headers {
            if !HOP_BY_HOP.iter().any(|h| name.eq_ignore_ascii_case(h))
                && !conn_tokens.iter().any(|t| name.eq_ignore_ascii_case(t))
            {
                rewritten.extend_from_slice(name.as_bytes());
                rewritten.extend_from_slice(b": ");
                rewritten.extend_from_slice(val.as_bytes());
                rewritten.extend_from_slice(b"\r\n");
            }
        }
        rewritten.extend_from_slice(b"\r\n");
        Ok(ParsedRequest::PlainHttp { host, port: 80, rewritten_head: rewritten, content_length: content_length.unwrap_or(0) })
    })()
    .unwrap_or_else(ParsedRequest::ErrorResponse);
    (res, meta)
}

enum TunnelMode {
    Bidirectional,
}

async fn read_more(s: &mut TcpStream, buf: &mut Vec<u8>, max: usize) -> Option<()> {
    let want = max.checked_sub(buf.len())?;
    if want == 0 {
        return None;
    }
    buf.reserve(want.min(READ_CHUNK_SIZE));
    match (&mut *s).take(want as u64).read_buf(buf).await {
        Ok(n) if n > 0 => Some(()),
        _ => None,
    }
}

fn find_header_end(buf: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    while let Some(rel) = buf[i..].iter().position(|&b| b == b'\r') {
        let pos = i + rel;
        if buf.get(pos..pos + 4) == Some(b"\r\n\r\n") {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

async fn read_request_head(client: &mut TcpStream) -> Option<(HeadBuf, usize)> {
    let (mut buf, mut scan_from) = (HeadBuf::take(READ_CHUNK_SIZE), 0usize);
    loop {
        read_more(client, &mut buf, 16384).await?;
        if let Some(pos) = find_header_end(&buf, scan_from) {
            return Some((buf, pos));
        }
        scan_from = buf.len().saturating_sub(3);
    }
}

async fn read_initial_tls_hello(client: &mut TcpStream, first: &mut Vec<u8>) -> bool {
    if first.is_empty() && read_more(client, first, MAX_CLIENT_HELLO_BYTES).await.is_none() {
        return false;
    }
    if first[0] == 0x16 {
        while first.len() < 5 && read_more(client, first, MAX_CLIENT_HELLO_BYTES).await.is_some() {}
        if first.len() >= 5 {
            let need = (5 + u16::from_be_bytes([first[3], first[4]]) as usize).min(MAX_CLIENT_HELLO_BYTES);
            while first.len() < need && read_more(client, first, need).await.is_some() {}
        }
    }
    true
}

static UPSTREAM_POOL: Mutex<Vec<(String, u16, TcpStream, Instant)>> = Mutex::new(Vec::new());

fn take_pooled_upstream(host: &str, port: u16) -> Option<TcpStream> {
    let now = Instant::now();
    let mut pool = UPSTREAM_POOL.lock().ok()?;
    pool.retain(|(_, _, _, ts)| now.duration_since(*ts) < UPSTREAM_IDLE_TTL);
    let pos = pool.iter().rposition(|(h, p, _, _)| *p == port && h == host)?;
    Some(pool.swap_remove(pos).2)
}

fn return_pooled_upstream(host: String, port: u16, stream: TcpStream) {
    let now = Instant::now();
    if let Ok(mut pool) = UPSTREAM_POOL.lock() {
        pool.retain(|(_, _, _, ts)| now.duration_since(*ts) < UPSTREAM_IDLE_TTL);
        if pool.len() < MAX_UPSTREAM_POOLED {
            pool.push((host, port, stream, now));
        }
    }
}

enum RespFraming {
    None,
    ContentLength(u64),
    Chunked,
    UntilEof,
}

fn parse_http_response_head(head: &str, is_head_req: bool) -> Option<(u16, RespFraming, bool)> {
    let mut lines = head.split("\r\n");
    let status_line = lines.next()?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next()?;
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return None;
    }
    let status = parts.next()?.parse::<u16>().ok()?;
    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;
    let mut conn_close = false;
    let mut conn_keep_alive = false;

    for line in lines {
        let (name, val) = line.split_once(':')?;
        let val = val.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if val.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked")) {
                is_chunked = true;
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            let len = val
                .bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| val.parse::<u64>().ok())
                .flatten()?;
            if let Some(prev) = content_length {
                if prev != len {
                    return None;
                }
            }
            content_length = Some(len);
        } else if name.eq_ignore_ascii_case("connection") {
            for tok in val.split(',').map(str::trim) {
                if tok.eq_ignore_ascii_case("close") {
                    conn_close = true;
                } else if tok.eq_ignore_ascii_case("keep-alive") {
                    conn_keep_alive = true;
                }
            }
        }
    }

    let framing = if is_head_req || matches!(status, 100..=199 | 204 | 304) {
        RespFraming::None
    } else if is_chunked {
        RespFraming::Chunked
    } else if let Some(len) = content_length {
        RespFraming::ContentLength(len)
    } else {
        RespFraming::UntilEof
    };

    let upstream_keep_alive = !matches!(framing, RespFraming::UntilEof)
        && !(is_chunked && content_length.is_some())
        && !conn_close
        && (version == "HTTP/1.1" || conn_keep_alive);

    Some((status, framing, upstream_keep_alive))
}

async fn read_head_from(stream: &mut TcpStream, buf: &mut HeadBuf) -> Option<usize> {
    let mut scan_from = buf.len().saturating_sub(3);
    loop {
        if let Some(pos) = find_header_end(buf, scan_from) {
            return Some(pos);
        }
        scan_from = buf.len().saturating_sub(3);
        read_more(stream, buf, 32768).await?;
    }
}

async fn forward_chunked_body(
    server: &mut TcpStream,
    client: &mut TcpStream,
    pend: &mut HeadBuf,
    active: &AtomicBool,
) -> Result<(), ()> {
    loop {
        let line_end = loop {
            if let Some(rel) = pend.windows(2).position(|w| w == b"\r\n") {
                break rel;
            }
            if pend.len() >= 4096 {
                return Err(());
            }
            read_more(server, pend, 4096).await.ok_or(())?;
        };
        let line = std::str::from_utf8(&pend[..line_end]).map_err(|_| ())?;
        let hex = line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex, 16).map_err(|_| ())?;

        client.write_all(&pend[..line_end + 2]).await.map_err(|_| ())?;
        active.store(true, Ordering::Relaxed);
        pend.drain(..line_end + 2);

        if chunk_size == 0 {
            loop {
                if pend.starts_with(b"\r\n") {
                    client.write_all(b"\r\n").await.map_err(|_| ())?;
                    pend.drain(..2);
                    return Ok(());
                }
                if let Some(pos) = find_header_end(pend, 0) {
                    let end = pos + 4;
                    client.write_all(&pend[..end]).await.map_err(|_| ())?;
                    pend.drain(..end);
                    return Ok(());
                }
                if pend.len() >= 16384 {
                    return Err(());
                }
                read_more(server, pend, 16384).await.ok_or(())?;
            }
        }

        let need = chunk_size.checked_add(2).ok_or(())?;
        let have = pend.len().min(need);
        if have > 0 {
            client.write_all(&pend[..have]).await.map_err(|_| ())?;
            active.store(true, Ordering::Relaxed);
            pend.drain(..have);
        }
        let rem = need - have;
        if rem > 0 {
            relay_dir(server, client, RelayPoolKind::S2c, Some(rem as u64), active).await?;
        }
    }
}

async fn handle_plain_http(
    mut client: TcpStream,
    pac_path: &str,
    pac_response: &[u8],
    mut rest: HeadBuf,
    mut host: String,
    mut port: u16,
    mut rewritten_head: Vec<u8>,
    mut content_length: u64,
    mut meta: PlainHttpMeta,
) {
    let active = AtomicBool::new(false);
    loop {
        if rest.len() as u64 > content_length && content_length > 0 {
            let _ = client.write_all(HTTP_400).await;
            return;
        }
        let in_rest = rest.len().min(content_length as usize);

        let (mut server, from_pool) = match take_pooled_upstream(&host, port) {
            Some(s) => (s, true),
            None => match connect_upstream(&host, port).await {
                Some(s) => (s, false),
                None => {
                    let _ = client.write_all(HTTP_502).await;
                    return;
                }
            },
        };

        let mut resp_buf = HeadBuf::take(READ_CHUNK_SIZE);
        let mut send_ok = if in_rest > 0 {
            let mut combined = Vec::with_capacity(rewritten_head.len() + in_rest);
            combined.extend_from_slice(&rewritten_head);
            combined.extend_from_slice(&rest[..in_rest]);
            rest.drain(..in_rest);
            server.write_all(&combined).await.is_ok()
        } else {
            server.write_all(&rewritten_head).await.is_ok()
        };

        let mut resp_hdr_end = if send_ok {
            let req_body_rem = content_length - in_rest as u64;
            if req_body_rem > 0
                && relay_dir(&client, &server, RelayPoolKind::C2s, Some(req_body_rem), &active).await.is_err()
            {
                return;
            }
            read_head_from(&mut server, &mut resp_buf).await
        } else {
            None
        };

        if resp_hdr_end.is_none() && from_pool && content_length == 0 && resp_buf.is_empty() {
            let Some(fresh) = connect_upstream(&host, port).await else {
                let _ = client.write_all(HTTP_502).await;
                return;
            };
            server = fresh;
            resp_buf.clear();
            send_ok = server.write_all(&rewritten_head).await.is_ok();
            resp_hdr_end = if send_ok {
                read_head_from(&mut server, &mut resp_buf).await
            } else {
                None
            };
        }

        let Some(mut hdr_end) = resp_hdr_end else {
            let _ = client.write_all(HTTP_502).await;
            return;
        };

        let (framing, upstream_keep_alive) = loop {
            let Some((status, framing, keep_alive)) = std::str::from_utf8(&resp_buf[..hdr_end])
                .ok()
                .and_then(|h| parse_http_response_head(h, meta.is_head))
            else {
                let _ = client.write_all(HTTP_502).await;
                return;
            };
            if client.write_all(&resp_buf[..hdr_end + 4]).await.is_err() {
                return;
            }
            resp_buf.drain(..hdr_end + 4);
            if (100..200).contains(&status) {
                let Some(next_end) = read_head_from(&mut server, &mut resp_buf).await else {
                    return;
                };
                hdr_end = next_end;
                continue;
            }
            break (framing, keep_alive);
        };

        let body_ok = {
            let idle = async {
                loop {
                    sleep(Duration::from_secs(300)).await;
                    if !active.swap(false, Ordering::Relaxed) {
                        break;
                    }
                }
            };
            let transfer = async {
                match framing {
                    RespFraming::None => true,
                    RespFraming::ContentLength(len) => {
                        let already = resp_buf.len().min(len as usize);
                        if already > 0 {
                            if client.write_all(&resp_buf[..already]).await.is_err() {
                                return false;
                            }
                            resp_buf.drain(..already);
                        }
                        let rem = len - already as u64;
                        if rem > 0 {
                            relay_dir(&server, &client, RelayPoolKind::S2c, Some(rem), &active).await.is_ok()
                        } else {
                            true
                        }
                    }
                    RespFraming::Chunked => {
                        forward_chunked_body(&mut server, &mut client, &mut resp_buf, &active).await.is_ok()
                    }
                    RespFraming::UntilEof => {
                        if !resp_buf.is_empty() && client.write_all(&resp_buf).await.is_err() {
                            return false;
                        }
                        let _ = relay_dir(&server, &client, RelayPoolKind::S2c, None, &active).await;
                        false
                    }
                }
            };
            tokio::select! {
                biased;
                ok = transfer => ok,
                _ = idle => false,
            }
        };

        if !body_ok {
            return;
        }
        if upstream_keep_alive && resp_buf.is_empty() {
            return_pooled_upstream(host, port, server);
        }
        if !meta.client_keep_alive {
            return;
        }

        let Ok(Some(next_end)) = timeout(Duration::from_secs(30), read_head_from(&mut client, &mut rest)).await else {
            return;
        };
        let next_parsed = match std::str::from_utf8(&rest[..next_end]) {
            Ok(h) => parse_http_request_with_meta(h, pac_path),
            Err(_) => (ParsedRequest::ErrorResponse(HTTP_400), PlainHttpMeta { is_head: false, client_keep_alive: false }),
        };
        match next_parsed.0 {
            ParsedRequest::PlainHttp {
                host: nh,
                port: np,
                rewritten_head: nr,
                content_length: nc,
            } => {
                host = nh.into_owned();
                port = np;
                rewritten_head = nr;
                content_length = nc;
                meta = next_parsed.1;
                rest.drain(..next_end + 4);
            }
            ParsedRequest::ServePac => {
                let _ = client.write_all(pac_response).await;
                return;
            }
            ParsedRequest::ErrorResponse(resp) => {
                let _ = client.write_all(resp).await;
                return;
            }
            ParsedRequest::Connect { .. } => {
                let _ = client.write_all(HTTP_400).await;
                return;
            }
        }
    }
}

enum HandshakeAction {
    Tunnel(TcpStream, TcpStream, TunnelMode),
    PlainHttp {
        client: TcpStream,
        rest: HeadBuf,
        host: String,
        port: u16,
        rewritten_head: Vec<u8>,
        content_length: u64,
        meta: PlainHttpMeta,
    },
}

async fn handshake(mut client: TcpStream, pac_path: &str, pac_response: &[u8]) -> Option<HandshakeAction> {
    configure_client(&client);
    let (mut buf, header_end) = read_request_head(&mut client).await?;
    let (parsed, meta) = std::str::from_utf8(&buf[..header_end])
        .map_or((ParsedRequest::ErrorResponse(HTTP_400), PlainHttpMeta { is_head: false, client_keep_alive: false }), |h| {
            parse_http_request_with_meta(h, pac_path)
        });

    enum PendingKind {
        ServePac,
        Error(&'static [u8]),
        PlainHttp { host: String, port: u16, rewritten_head: Vec<u8>, content_length: u64 },
        Connect { host_buf: [u8; 256], host_len: usize, port: u16 },
    }

    let pending = match parsed {
        ParsedRequest::ServePac => PendingKind::ServePac,
        ParsedRequest::ErrorResponse(resp) => PendingKind::Error(resp),
        ParsedRequest::PlainHttp { host, port, rewritten_head, content_length } => PendingKind::PlainHttp {
            host: host.into_owned(),
            port,
            rewritten_head,
            content_length,
        },
        ParsedRequest::Connect { host, port } => {
            let mut host_buf = [0u8; 256];
            let host_len = host.len();
            host_buf[..host_len].copy_from_slice(host.as_bytes());
            PendingKind::Connect { host_buf, host_len, port }
        }
    };

    let tail_start = header_end + 4;
    if tail_start == buf.len() {
        buf.clear();
    } else {
        buf.drain(..tail_start);
    }
    let mut rest = buf;

    match pending {
        PendingKind::ServePac => { let _ = client.write_all(pac_response).await; None }
        PendingKind::Error(resp) => { let _ = client.write_all(resp).await; None }
        PendingKind::PlainHttp { host, port, rewritten_head, content_length } => {
            Some(HandshakeAction::PlainHttp { client, rest, host, port, rewritten_head, content_length, meta })
        }
        PendingKind::Connect { host_buf, host_len, port } => {
            let host = std::str::from_utf8(&host_buf[..host_len]).ok()?;
            let ((), mut server) = tokio::try_join!(
                async {
                    client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .map_err(|_| ())?;
                    if read_initial_tls_hello(&mut client, &mut rest).await {
                        Ok(())
                    } else {
                        Err(())
                    }
                },
                async { connect_upstream(host, port).await.ok_or(()) }
            )
            .ok()?;
            if rest[0] == 0x16 && rest.len() >= 7 {
                let rec_len = u16::from_be_bytes([rest[3], rest[4]]) as usize;
                if rec_len >= 2 && rest.len() >= 5 + rec_len {
                    let (v1, v2, first_byte) = (rest[1], rest[2], rest[5]);
                    let [rh, rl] = ((rec_len - 1) as u16).to_be_bytes();
                    let rec1 = [0x16, v1, v2, 0, 1, first_byte];
                    rest[1..6].copy_from_slice(&[0x16, v1, v2, rh, rl]);
                    server.write_all(&rec1).await.ok()?;
                    tokio::task::yield_now().await;
                    server.write_all(&rest[1..]).await.ok()?;
                } else {
                    server.write_all(&rest[..1]).await.ok()?;
                    tokio::task::yield_now().await;
                    server.write_all(&rest[1..]).await.ok()?;
                }
            } else {
                server.write_all(&rest).await.ok()?;
            }
            Some(HandshakeAction::Tunnel(client, server, TunnelMode::Bidirectional))
        }
    }
}

thread_local! {
    static TLS_HEAD_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static TLS_C2S_POOL: RefCell<Vec<Box<[u8]>>> = const { RefCell::new(Vec::new()) };
    static TLS_S2C_POOL: RefCell<Vec<Box<[u8]>>> = const { RefCell::new(Vec::new()) };
}

static GLOBAL_HEAD_POOL: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
static GLOBAL_C2S_POOL: Mutex<Vec<Box<[u8]>>> = Mutex::new(Vec::new());
static GLOBAL_S2C_POOL: Mutex<Vec<Box<[u8]>>> = Mutex::new(Vec::new());

struct HeadBuf(Vec<u8>);

impl HeadBuf {
    fn take(min_cap: usize) -> Self {
        let reused = TLS_HEAD_POOL
            .try_with(|c| c.try_borrow_mut().ok().and_then(|mut v| v.pop()))
            .ok()
            .flatten()
            .or_else(|| GLOBAL_HEAD_POOL.lock().ok().and_then(|mut g| g.pop()));
        let mut buf = reused.unwrap_or_else(|| Vec::with_capacity(min_cap));
        buf.clear();
        if buf.capacity() < min_cap {
            buf.reserve(min_cap);
        }
        Self(buf)
    }
}
impl Deref for HeadBuf {
    type Target = Vec<u8>;
    fn deref(&self) -> &Self::Target { &self.0 }
}
impl DerefMut for HeadBuf {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.0 }
}
impl Drop for HeadBuf {
    fn drop(&mut self) {
        if self.0.capacity() == 0 {
            return;
        }
        let mut spilled = None;
        let _ = TLS_HEAD_POOL.try_with(|c| {
            if let Ok(mut g) = c.try_borrow_mut() {
                if g.len() < MAX_HEAD_POOLED_PER_THREAD {
                    let mut b = std::mem::take(&mut self.0);
                    b.clear();
                    g.push(b);
                } else {
                    let mut b = std::mem::take(&mut self.0);
                    b.clear();
                    spilled = Some(b);
                }
            }
        });
        let overflow = spilled.or_else(|| {
            (self.0.capacity() > 0).then(|| {
                let mut b = std::mem::take(&mut self.0);
                b.clear();
                b
            })
        });
        if let Some(buf) = overflow {
            if let Ok(mut g) = GLOBAL_HEAD_POOL.lock() {
                if g.len() < MAX_GLOBAL_HEAD_POOLED {
                    g.push(buf);
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum RelayPoolKind {
    C2s,
    S2c,
}

struct RelayBuf {
    buf: Box<[u8]>,
    kind: RelayPoolKind,
}

impl RelayBuf {
    fn take(kind: RelayPoolKind) -> Self {
        let (tls, global, size) = match kind {
            RelayPoolKind::C2s => (&TLS_C2S_POOL, &GLOBAL_C2S_POOL, RELAY_BUF_C2S),
            RelayPoolKind::S2c => (&TLS_S2C_POOL, &GLOBAL_S2C_POOL, RELAY_BUF_S2C),
        };
        let reused = tls
            .try_with(|c| c.try_borrow_mut().ok().and_then(|mut v| v.pop()))
            .ok()
            .flatten()
            .or_else(|| global.lock().ok().and_then(|mut g| g.pop()));
        let buf = reused.unwrap_or_else(|| vec![0u8; size].into_boxed_slice());
        Self { buf, kind }
    }
}
impl Deref for RelayBuf {
    type Target = [u8];
    fn deref(&self) -> &Self::Target { &self.buf }
}
impl DerefMut for RelayBuf {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.buf }
}
impl Drop for RelayBuf {
    fn drop(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let (tls, global) = match self.kind {
            RelayPoolKind::C2s => (&TLS_C2S_POOL, &GLOBAL_C2S_POOL),
            RelayPoolKind::S2c => (&TLS_S2C_POOL, &GLOBAL_S2C_POOL),
        };
        let mut spilled = None;
        let _ = tls.try_with(|c| {
            if let Ok(mut g) = c.try_borrow_mut() {
                if g.len() < MAX_RELAY_POOLED_PER_THREAD {
                    g.push(std::mem::take(&mut self.buf));
                } else {
                    spilled = Some(std::mem::take(&mut self.buf));
                }
            }
        });
        let overflow = spilled.or_else(|| (!self.buf.is_empty()).then(|| std::mem::take(&mut self.buf)));
        if let Some(buf) = overflow {
            if let Ok(mut g) = global.lock() {
                if g.len() < MAX_GLOBAL_RELAY_POOLED {
                    g.push(buf);
                }
            }
        }
    }
}

fn shutdown_write(stream: &TcpStream) {
    unsafe {
        shutdown(stream.as_raw_socket() as _, SD_SEND as i32);
    }
}

async fn relay_dir(
    src: &TcpStream,
    dst: &TcpStream,
    kind: RelayPoolKind,
    limit: Option<u64>,
    active: &AtomicBool,
) -> Result<(), ()> {
    let mut rem = match limit {
        Some(0) => return Ok(()),
        Some(r) => r,
        None => u64::MAX,
    };

    loop {
        src.readable().await.map_err(|_| ())?;
        let mut buf = RelayBuf::take(kind);
        let mut burst = 0usize;

        loop {
            let max_read = if limit.is_some() {
                rem.min(buf.len() as u64) as usize
            } else {
                buf.len()
            };
            match src.try_read(&mut buf[..max_read]) {
                Ok(0) => {
                    shutdown_write(dst);
                    return Ok(());
                }
                Ok(n) => {
                    active.store(true, Ordering::Relaxed);
                    let mut written = 0usize;
                    while written < n {
                        match dst.try_write(&buf[written..n]) {
                            Ok(0) => return Err(()),
                            Ok(w) => written += w,
                            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                                dst.writable().await.map_err(|_| ())?;
                            }
                            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                            Err(_) => return Err(()),
                        }
                    }
                    if limit.is_some() {
                        rem -= n as u64;
                        if rem == 0 {
                            return Ok(());
                        }
                    }
                    burst += n;
                    if burst >= RELAY_MAX_BURST {
                        drop(buf);
                        tokio::task::yield_now().await;
                        break;
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    shutdown_write(dst);
                    return Err(());
                }
            }
        }
    }
}

async fn relay_with_idle_timeout(
    client: TcpStream,
    server: TcpStream,
    mode: TunnelMode,
    idle_limit: Duration,
) {
    let active = AtomicBool::new(false);
    let TunnelMode::Bidirectional = mode;
    let c2s = relay_dir(&client, &server, RelayPoolKind::C2s, None, &active);
    let s2c = relay_dir(&server, &client, RelayPoolKind::S2c, None, &active);
    let idle = async {
        loop {
            sleep(idle_limit).await;
            if !active.swap(false, Ordering::Relaxed) {
                break;
            }
        }
    };

    tokio::select! {
        biased;
        _ = async { tokio::try_join!(c2s, s2c) } => {}
        _ = idle => {}
    }
}

async fn handle_client(client: TcpStream, pac_path: Arc<str>, pac_response: Arc<[u8]>) {
    match timeout(HANDSHAKE_TIMEOUT, handshake(client, &pac_path, &pac_response)).await {
        Ok(Some(HandshakeAction::Tunnel(c, s, mode))) => {
            relay_with_idle_timeout(c, s, mode, Duration::from_secs(300)).await;
        }
        Ok(Some(HandshakeAction::PlainHttp { client, rest, host, port, rewritten_head, content_length, meta })) => {
            Box::pin(handle_plain_http(client, &pac_path, &pac_response, rest, host, port, rewritten_head, content_length, meta)).await;
        }
        _ => {}
    }
}

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn try_acquire_conn(active: &Arc<AtomicUsize>, max: usize) -> Option<ConnGuard> {
    active
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| (n < max).then_some(n + 1))
        .ok()
        .map(|_| ConnGuard(active.clone()))
}

async fn run_proxy(
    listener: TcpListener,
    pac_path: Arc<str>,
    pac_response: Arc<[u8]>,
    mut shutdown_rx: oneshot::Receiver<()>,
) {
    configure_listener(&listener);

    tokio::spawn(async {
        if let Some((&first, rest)) = PREWARM_HOSTS.split_first() {
            let _ = resolve_validated_host(first, false).await;
            let mut set = JoinSet::new();
            let mut iter = rest.iter().copied();
            for _ in 0..6 {
                if let Some(host) = iter.next() {
                    set.spawn(async move {
                        let _ = resolve_validated_host(host, false).await;
                    });
                }
            }
            while set.join_next().await.is_some() {
                if let Some(host) = iter.next() {
                    set.spawn(async move {
                        let _ = resolve_validated_host(host, false).await;
                    });
                }
            }
        }
    });

    let active_conns = Arc::new(AtomicUsize::new(0));
    loop {
        tokio::select! {
            biased;
            res = listener.accept() => {
                let Ok((stream, _)) = res else { sleep(Duration::from_millis(50)).await; continue; };
                let Some(guard) = try_acquire_conn(&active_conns, 512) else { continue; };
                let (path, resp) = (pac_path.clone(), pac_response.clone());
                tokio::spawn(async move {
                    handle_client(stream, path, resp).await;
                    drop(guard);
                });
            }
            _ = &mut shutdown_rx => break,
        }
    }
}

const HELP_TEXT: &str = concat!(
    "steam-unblock ",
    env!("CARGO_PKG_VERSION"),
    "\n",
    "Local PAC proxy and TLS ClientHello splitter for Steam domains.\n\n",
    "Usage:\n",
    "  steam-unblock.exe [OPTION]\n\n",
    "Options:\n",
    "  -i, --install      Install autostart and launch in background\n",
    "  -u, --uninstall    Stop running instance, remove autostart, and restore proxy\n",
    "  -s, --stop         Stop the running instance\n",
    "  -h, --help         Show this help message\n",
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliAction {
    Run,
    Install,
    Uninstall,
    Stop,
    Help,
}

fn parse_cli_args<I, S>(args: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter().skip(1);
    let Some(first) = iter.next() else {
        return Ok(CliAction::Run);
    };
    let action = match first.as_ref() {
        "-i" | "--install" => CliAction::Install,
        "-u" | "--uninstall" => CliAction::Uninstall,
        "-s" | "--stop" => CliAction::Stop,
        "-h" | "--help" | "-?" | "/?" => CliAction::Help,
        other => return Err(format!("Unknown option: {other}\n\n{HELP_TEXT}")),
    };
    if let Some(extra) = iter.next() {
        return Err(format!("Unexpected argument: {}\n\n{HELP_TEXT}", extra.as_ref()));
    }
    Ok(action)
}

fn write_cli_output(text: &str, is_err: bool) -> bool {
    let std_id = if is_err { STD_ERROR_HANDLE } else { STD_OUTPUT_HANDLE };
    unsafe {
        let mut h = GetStdHandle(std_id);
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            if AttachConsole(ATTACH_PARENT_PROCESS) == 0 && GetLastError() != ERROR_ACCESS_DENIED {
                return false;
            }
            h = GetStdHandle(std_id);
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                return false;
            }
        }
        let mut mode = 0u32;
        if GetConsoleMode(h, &mut mode) != 0 {
            let utf16: Vec<u16> = OsStr::new(text).encode_wide().collect();
            let mut written_total = 0usize;
            while written_total < utf16.len() {
                let mut written = 0u32;
                let chunk = &utf16[written_total..];
                let len = chunk.len().min(u32::MAX as usize) as u32;
                if WriteConsoleW(h, chunk.as_ptr(), len, &mut written, null()) == 0 || written == 0 {
                    return false;
                }
                written_total += written as usize;
            }
            return true;
        }
        use std::io::Write;
        use std::os::windows::io::FromRawHandle;
        let mut f = std::mem::ManuallyDrop::new(std::fs::File::from_raw_handle(h as _));
        f.write_all(text.as_bytes()).is_ok() && f.flush().is_ok()
    }
}

fn show_cli_message(text: &str, is_err: bool) {
    if !write_cli_output(text, is_err) {
        let flags = MB_OK | if is_err { MB_ICONERROR } else { MB_ICONINFORMATION };
        unsafe {
            MessageBoxW(null_mut(), wide(text).as_ptr(), wide("Steam Unblock").as_ptr(), flags);
        }
    }
}

fn main() {
    match parse_cli_args(std::env::args()) {
        Ok(CliAction::Run) => {}
        Ok(CliAction::Install) => {
            if let Err(e) = install_autostart() {
                show_cli_message(&format!("Failed to install autostart: {e}\n"), true);
                std::process::exit(1);
            }
            return;
        }
        Ok(CliAction::Uninstall) => {
            uninstall_autostart();
            return;
        }
        Ok(CliAction::Stop) => {
            signal_stop();
            return;
        }
        Ok(CliAction::Help) => {
            show_cli_message(HELP_TEXT, false);
            return;
        }
        Err(msg) => {
            show_cli_message(&msg, true);
            std::process::exit(2);
        }
    }

    let (_mutex, stop_event) = unsafe {
        let m = WinPtr(CreateMutexW(null(), 1, wide(MUTEX_NAME).as_ptr()), CloseHandle);
        if m.0.is_null() || GetLastError() == ERROR_ALREADY_EXISTS { return; }
        let ev = WinPtr(CreateEventW(null(), 1, 0, wide(STOP_EVENT_NAME).as_ptr()), CloseHandle);
        if ev.0.is_null() || GetLastError() == ERROR_ALREADY_EXISTS { return; }
        (m, ev)
    };

    let mut b = [0u8; 16];
    if unsafe { BCryptGenRandom(null_mut(), b.as_mut_ptr(), 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) } != 0 {
        return;
    }
    let pac_path: Arc<str> = Arc::from(format!("/proxy-{:032x}.pac", u128::from_ne_bytes(b)));

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (ready_tx, ready_rx) = oneshot::channel::<u16>();
    let worker_pac_path = pac_path.clone();

    let worker = thread::spawn(move || {
        let threads = thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 4));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(threads)
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(async move {
            let Ok((listener, port)) = TcpListener::bind(("127.0.0.1", 0)).await.and_then(|l| l.local_addr().map(|a| (l, a.port()))) else {
                return;
            };
            let _ = ready_tx.send(port);
            run_proxy(listener, worker_pac_path, build_pac_response(port), shutdown_rx).await;
        });
    });

    if let Some(port) = ready_rx.blocking_recv().ok().filter(|&p| enable_pac_proxy(p, &pac_path).is_ok()) {
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_proxy();
            default_hook(info);
        }));
        let _restore_guard = Defer(Some(restore_proxy));
        wait_for_shutdown(stop_event.0, port);
    }

    let _ = shutdown_tx.send(());
    let _ = worker.join();
}

