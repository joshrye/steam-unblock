#![windows_subsystem = "windows"]

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, OsStr, OsString};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::AsRawSocket;
use std::path::PathBuf;
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{sleep, sleep_until, timeout, Instant as TokioInstant};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, ERROR_CLASS_ALREADY_EXISTS, HANDLE, HWND,
    LPARAM, LRESULT, POINT, WAIT_ABANDONED, WAIT_FAILED, WAIT_OBJECT_0, WPARAM,
};
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption,
    WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_DISABLE_REDIRECTS,
    WINHTTP_FLAG_SECURE, WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_STATUS_CODE,
};
use windows_sys::Win32::Networking::WinInet::{
    InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
};
use windows_sys::Win32::Networking::WinSock::{tcp_keepalive, WSAIoctl, SIO_KEEPALIVE_VALS};
use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
use windows_sys::Win32::System::Com::CoTaskMemFree;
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
    MsgWaitForMultipleObjects, PeekMessageW, PostMessageW, PostQuitMessage, RegisterClassW,
    RegisterWindowMessageW, SetForegroundWindow, TrackPopupMenu, TranslateMessage, HICON,
    LR_DEFAULTCOLOR, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, PM_REMOVE, QS_ALLINPUT,
    SM_CXSMICON, SM_CYSMICON, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_NONOTIFY, TPM_RETURNCMD,
    TPM_RIGHTBUTTON, WM_CLOSE, WM_DESTROY, WM_ENDSESSION, WM_LBUTTONUP, WM_NULL,
    WM_QUERYENDSESSION, WM_QUIT, WM_RBUTTONUP, WM_USER, WNDCLASSW, WS_OVERLAPPED,
};

const REG_IE: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const REG_RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const APP_NAME: &str = "SteamUnblock";
const MUTEX_NAME: &str = "Local\\SteamUnblock_Mutex";
const STOP_EVENT_NAME: &str = "Local\\SteamUnblock_Stop";
const TRAY_ICON_BYTES: &[u8] = include_bytes!("../assets/steamunlock.ico");
const WM_TRAYICON: u32 = WM_USER + 1;
const ID_TRAY_EXIT: usize = 1002;

const MAX_DNS_ENTRIES: usize = 256;
const MAX_CLIENT_HELLO_BYTES: usize = 16384;
const MAX_DNS_TTL: u32 = 900;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const DOH_TIMEOUT: Duration = Duration::from_secs(3);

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
        let os = OsString::from_wide(std::slice::from_raw_parts(raw, len));
        CoTaskMemFree(raw as *const _);
        PathBuf::from(os).join("steam-unblock")
    };
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn generate_pac_path() -> io::Result<String> {
    let mut b = [0u8; 16];
    if unsafe { BCryptGenRandom(null_mut(), b.as_mut_ptr(), 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) } != 0 {
        return Err(io::Error::other("rng"));
    }
    Ok(format!("/proxy-{:032x}.pac", u128::from_ne_bytes(b)))
}

fn build_pac_response(port: u16) -> Arc<[u8]> {
    let domains = STEAM_DOMAINS.join("\",\"");
    let body = format!(
        "function FindProxyForURL(url,host){{host=host.toLowerCase();var d=[\"{domains}\"];for(var i=0;i<d.length;i++)if(host==d[i]||dnsDomainIs(host,\".\"+d[i]))return\"PROXY 127.0.0.1:{port}; DIRECT\";return\"DIRECT\";}}\n"
    );
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: max-age=300\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

fn reg_get_str(h: HKEY, name: &str) -> Option<String> {
    let w = wide(name);
    let (mut ty, mut bytes) = (0u32, 0u32);
    if unsafe { RegQueryValueExW(h, w.as_ptr(), null(), &mut ty, null_mut(), &mut bytes) } != 0
        || !matches!(ty, REG_SZ | REG_EXPAND_SZ)
        || bytes < 2
    {
        return None;
    }
    let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
    if unsafe { RegQueryValueExW(h, w.as_ptr(), null(), &mut ty, buf.as_mut_ptr() as _, &mut bytes) } != 0 {
        return None;
    }
    let len = (bytes as usize / 2).min(buf.len());
    let end = buf[..len].iter().position(|&c| c == 0).unwrap_or(len);
    String::from_utf16(&buf[..end]).ok()
}

fn reg_get_u32(h: HKEY, name: &str) -> Option<u32> {
    let (mut ty, mut val, mut sz) = (0u32, 0u32, 4u32);
    (unsafe { RegQueryValueExW(h, wide(name).as_ptr(), null(), &mut ty, &mut val as *mut _ as _, &mut sz) } == 0
        && ty == REG_DWORD
        && sz == 4)
        .then_some(val)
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
    let t = url.trim();
    let l = t.to_ascii_lowercase();
    let own = (l.starts_with("http://127.0.0.1:") || l.starts_with("http://localhost:")) && l.ends_with(".pac");
    !own && (l.starts_with("http://") || l.starts_with("https://")) && !t.bytes().any(|b| b.is_ascii_control() || b == b' ')
}

fn serialize_proxy_backup(b: &ProxyBackup) -> String {
    let mut out = String::new();
    for (k, v) in [
        ("AutoConfigURL", b.auto_config_url.as_deref()),
        ("ProxyServer", b.proxy_server.as_deref()),
        ("ProxyOverride", b.proxy_override.as_deref()),
    ] {
        if let Some(s) = v.filter(|s| !s.contains(['\r', '\n'])) {
            let _ = writeln!(out, "{k}={s}");
        }
    }
    if let Some(en) = b.proxy_enable {
        let _ = writeln!(out, "ProxyEnable={en}");
    }
    out
}

fn deserialize_proxy_backup(raw: &str) -> ProxyBackup {
    let mut b = ProxyBackup::default();
    for line in raw.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        match k {
            "AutoConfigURL" if is_safe_restored_pac_url(v) => b.auto_config_url = Some(v.into()),
            "ProxyEnable" => b.proxy_enable = v.trim().parse().ok(),
            "ProxyServer" if !v.bytes().any(|c| c.is_ascii_control()) => b.proxy_server = Some(v.into()),
            "ProxyOverride" if !v.bytes().any(|c| c.is_ascii_control()) => b.proxy_override = Some(v.into()),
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
            proxy_enable: reg_get_u32(key.0, "ProxyEnable"),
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
    let backup = data_dir()
        .ok()
        .and_then(|dir| {
            let p = dir.join("orig_proxy.txt");
            if let Ok(raw) = fs::read_to_string(&p) {
                let _ = fs::remove_file(&p);
                return Some(deserialize_proxy_backup(&raw));
            }
            let lp = dir.join("orig_pac.txt");
            let raw = fs::read_to_string(&lp).ok()?;
            let _ = fs::remove_file(&lp);
            let u = raw.trim().to_string();
            Some(ProxyBackup {
                auto_config_url: is_safe_restored_pac_url(&u).then_some(u),
                ..Default::default()
            })
        })
        .unwrap_or_default();

    if let Ok(key) = reg_open(REG_IE, KEY_WRITE) {
        for (name, val) in [
            ("AutoConfigURL", backup.auto_config_url.as_deref()),
            ("ProxyServer", backup.proxy_server.as_deref()),
            ("ProxyOverride", backup.proxy_override.as_deref()),
        ] {
            match val {
                Some(v) => { let _ = reg_set_str(key.0, name, v); }
                None => reg_del(key.0, name),
            }
        }
        match backup.proxy_enable {
            Some(en) => { let _ = reg_set(key.0, "ProxyEnable", REG_DWORD, &en.to_ne_bytes()); }
            None => reg_del(key.0, "ProxyEnable"),
        }
    }
    notify_wininet();
}

struct RestoreGuard;
impl Drop for RestoreGuard {
    fn drop(&mut self) {
        restore_proxy();
    }
}

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0); }
        }
    }
}

fn signal_stop() -> bool {
    unsafe {
        let ev = Handle(OpenEventW(EVENT_MODIFY_STATE, 0, wide(STOP_EVENT_NAME).as_ptr()));
        if ev.0.is_null() {
            return false;
        }
        SetEvent(ev.0);
        true
    }
}

fn stop_running_and_wait() {
    let signaled = signal_stop();
    unsafe {
        let m = Handle(OpenMutexW(0x0010_0000, 0, wide(MUTEX_NAME).as_ptr()));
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
                Err(e) if attempt < 19 && e.raw_os_error() == Some(32) => {
                    thread::sleep(Duration::from_millis(50));
                }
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
    static TRAY_STATE: RefCell<Option<TrayState>> = const { RefCell::new(None) };
}

struct TrayGuard;
impl Drop for TrayGuard {
    fn drop(&mut self) {
        if let Some(st) = TRAY_STATE.with(|c| c.borrow_mut().take()) {
            notify_tray(st, NIM_DELETE);
            unsafe {
                if !st.hicon.is_null() { DestroyIcon(st.hicon); }
                if !st.hwnd.is_null() { DestroyWindow(st.hwnd); }
            }
        }
    }
}

fn select_best_ico_entry(ico: &[u8], cx: i32, cy: i32) -> Option<(usize, usize)> {
    if ico.len() < 6 {
        return None;
    }
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    (0..count)
        .filter_map(|i| {
            let e = ico.get(6 + i * 16..22 + i * 16)?;
            let w = if e[0] == 0 { 256 } else { e[0] as i32 };
            let h = if e[1] == 0 { 256 } else { e[1] as i32 };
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
    let cx = unsafe { GetSystemMetrics(SM_CXSMICON) }.max(16);
    let cy = unsafe { GetSystemMetrics(SM_CYSMICON) }.max(16);
    let Some((off, size)) = select_best_ico_entry(TRAY_ICON_BYTES, cx, cy) else {
        return null_mut();
    };
    unsafe {
        CreateIconFromResourceEx(TRAY_ICON_BYTES[off..].as_ptr(), size as u32, 1, 0x0003_0000, cx, cy, LR_DEFAULTCOLOR)
    }
}

fn notify_tray(state: TrayState, cmd: u32) {
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = state.hwnd;
    nid.uID = 1;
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
        AppendMenuW(menu, MF_STRING | MF_GRAYED, 1001, wide(&format!("Steam Unblock (127.0.0.1:{port})")).as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        AppendMenuW(menu, MF_STRING, ID_TRAY_EXIT, wide("Exit").as_ptr());

        let mut pt = POINT { x: 0, y: 0 };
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

        if cmd == ID_TRAY_EXIT as i32 {
            restore_proxy();
            PostQuitMessage(0);
        }
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let state = TRAY_STATE.with(|c| *c.borrow());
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

fn wait_for_shutdown(stop_event: HANDLE, port: u16) {
    unsafe {
        let hinst = GetModuleHandleW(null());
        let cls = wide("SteamUnblockHiddenWnd");
        let mut wc: WNDCLASSW = std::mem::zeroed();
        wc.lpfnWndProc = Some(wnd_proc);
        wc.hInstance = hinst;
        wc.lpszClassName = cls.as_ptr();
        if RegisterClassW(&wc) == 0 && GetLastError() != ERROR_CLASS_ALREADY_EXISTS {
            return;
        }
        let taskbar_created_msg = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
        let hwnd = CreateWindowExW(0, cls.as_ptr(), cls.as_ptr(), WS_OVERLAPPED, 0, 0, 0, 0, null_mut(), null_mut(), hinst, null());
        if hwnd.is_null() {
            return;
        }
        let state = TrayState { hwnd, hicon: load_tray_icon(), port, taskbar_created_msg };
        TRAY_STATE.with(|c| *c.borrow_mut() = Some(state));
        let _guard = TrayGuard;
        notify_tray(state, NIM_ADD);

        let mut msg: MSG = std::mem::zeroed();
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
    !host.is_empty()
        && host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn normalize_and_validate_steam_host(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    (is_valid_hostname(&lower)
        && STEAM_DOMAINS
            .iter()
            .any(|&d| lower == d || lower.strip_suffix(d).is_some_and(|p| p.ends_with('.'))))
    .then_some(lower)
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
        || (a == 100 && (b & 0b1100_0000) == 64)
        || ip.is_loopback()
        || ip.is_link_local()
        || (a == 192 && b == 0 && c == 0)
        || ip.is_documentation()
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || ip.is_multicast()
        || a >= 240)
}

// --- Async DoH, Connection Pool, Single-Flight & LRU Cache ---

struct DnsCacheEntry {
    ips: Vec<Ipv4Addr>,
    expires_at: Instant,
    last_used: u64,
}

#[derive(Default)]
struct DnsCache {
    entries: HashMap<String, DnsCacheEntry>,
    tick: u64,
}

impl DnsCache {
    fn get(&mut self, host: &str, now: Instant) -> Option<Vec<Ipv4Addr>> {
        let e = self.entries.get_mut(host)?;
        if now < e.expires_at && !e.ips.is_empty() {
            self.tick += 1;
            e.last_used = self.tick;
            Some(e.ips.clone())
        } else {
            self.entries.remove(host);
            None
        }
    }

    fn insert(&mut self, host: String, ips: Vec<Ipv4Addr>, ttl_secs: u32, now: Instant) {
        if ips.is_empty() {
            return;
        }
        self.entries.retain(|_, e| e.expires_at > now);
        while self.entries.len() >= MAX_DNS_ENTRIES {
            let Some(k) = self.entries.iter().min_by_key(|(_, e)| e.last_used).map(|(k, _)| k.clone()) else {
                break;
            };
            self.entries.remove(&k);
        }
        self.tick += 1;
        let ttl = Duration::from_secs(ttl_secs.clamp(60, MAX_DNS_TTL) as u64);
        self.entries.insert(host, DnsCacheEntry { ips, expires_at: now + ttl, last_used: self.tick });
    }
}

type InFlightDnsMap = HashMap<String, watch::Receiver<Option<Vec<Ipv4Addr>>>>;

static DNS_CACHE: OnceLock<Mutex<DnsCache>> = OnceLock::new();
static IN_FLIGHT_DNS: OnceLock<Mutex<InFlightDnsMap>> = OnceLock::new();
static DOH_SESSION: OnceLock<Option<HttpHandle>> = OnceLock::new();

struct HttpHandle(*mut c_void);
unsafe impl Send for HttpHandle {}
unsafe impl Sync for HttpHandle {}
impl Drop for HttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WinHttpCloseHandle(self.0); }
        }
    }
}

fn dns_cache() -> &'static Mutex<DnsCache> {
    DNS_CACHE.get_or_init(|| Mutex::new(DnsCache::default()))
}

fn in_flight_dns() -> &'static Mutex<InFlightDnsMap> {
    IN_FLIGHT_DNS.get_or_init(|| Mutex::new(HashMap::new()))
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
        pos = skip_dns_name(pkt, pos)?.checked_add(4)?;
        if pos > pkt.len() {
            return None;
        }
    }
    let mut ips = Vec::new();
    let mut min_ttl = MAX_DNS_TTL;
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        let h = pkt.get(pos..pos + 10)?;
        let rtype = u16::from_be_bytes([h[0], h[1]]);
        let rclass = u16::from_be_bytes([h[2], h[3]]);
        let ttl = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
        let rdlen = u16::from_be_bytes([h[8], h[9]]) as usize;
        pos += 10;
        let rdata = pkt.get(pos..pos.checked_add(rdlen)?)?;
        if rtype == 1 && rclass == 1 && rdlen == 4 {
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

async fn read_more(s: &mut TcpStream, buf: &mut Vec<u8>, max: usize) -> Option<usize> {
    if buf.len() >= max {
        return None;
    }
    let old = buf.len();
    buf.resize(old + (max - old).min(2048), 0);
    match s.read(&mut buf[old..]).await {
        Ok(0) | Err(_) => {
            buf.truncate(old);
            None
        }
        Ok(n) => {
            buf.truncate(old + n);
            Some(n)
        }
    }
}

fn query_doh_provider(provider: &str, query_pkt: &[u8]) -> Option<(Vec<Ipv4Addr>, u32)> {
    let session = DOH_SESSION.get_or_init(|| unsafe {
        let s = WinHttpOpen(null(), WINHTTP_ACCESS_TYPE_NO_PROXY, null(), null(), 0);
        if s.is_null() {
            return None;
        }
        WinHttpSetTimeouts(s, 3000, 3000, 3000, 3000);
        Some(HttpHandle(s))
    }).as_ref()?;

    unsafe {
        let conn = HttpHandle(WinHttpConnect(session.0, wide(provider).as_ptr(), 443, 0));
        let req = HttpHandle(if conn.0.is_null() {
            null_mut()
        } else {
            WinHttpOpenRequest(
                conn.0, wide("POST").as_ptr(), wide("/dns-query").as_ptr(),
                null(), null(), null(), WINHTTP_FLAG_SECURE,
            )
        });
        if req.0.is_null() {
            return None;
        }
        let disable = WINHTTP_DISABLE_REDIRECTS;
        WinHttpSetOption(req.0, WINHTTP_OPTION_DISABLE_FEATURE, &disable as *const _ as _, 4);
        let hdrs = wide("Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n");
        if WinHttpSendRequest(
            req.0,
            hdrs.as_ptr(),
            u32::MAX,
            query_pkt.as_ptr() as _,
            query_pkt.len() as u32,
            query_pkt.len() as u32,
            0,
        ) == 0 || WinHttpReceiveResponse(req.0, null_mut()) == 0
        {
            return None;
        }
        let (mut status, mut sz) = (0u32, 4u32);
        if WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            &mut status as *mut _ as _,
            &mut sz,
            null_mut(),
        ) == 0 || status != 200
        {
            return None;
        }
        let mut body = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let mut read = 0u32;
            if WinHttpReadData(req.0, chunk.as_mut_ptr() as _, chunk.len() as u32, &mut read) == 0 {
                return None;
            }
            if read == 0 {
                break;
            }
            if body.len() + read as usize > 65536 {
                return None;
            }
            body.extend_from_slice(&chunk[..read as usize]);
        }
        parse_dns_response(&body)
    }
}

struct InFlightGuard(String);
impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = in_flight_dns().lock() {
            map.remove(&self.0);
        }
    }
}

async fn resolve_host(host: &str, bypass_cache: bool) -> Vec<Ipv4Addr> {
    let key = host.to_ascii_lowercase();
    if !is_valid_hostname(&key) || key.parse::<Ipv4Addr>().is_ok() {
        return Vec::new();
    }
    let now = Instant::now();
    if let Ok(mut cache) = dns_cache().lock() {
        if bypass_cache {
            cache.entries.remove(&key);
        } else if let Some(ips) = cache.get(&key, now) {
            return ips;
        }
    }

    let role = {
        let mut map = in_flight_dns().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rx) = map.get(&key) {
            Err(rx.clone())
        } else {
            let (tx, rx) = watch::channel(None);
            map.insert(key.clone(), rx);
            Ok((InFlightGuard(key.clone()), tx))
        }
    };

    match role {
        Err(mut rx) => loop {
            if let Some(ref ips) = *rx.borrow() {
                return ips.clone();
            }
            if rx.changed().await.is_err() {
                return Vec::new();
            }
        },
        Ok((_guard, tx)) => {
            let (ips, ttl_secs, from_doh) = 'resolve: {
                if let Some(q) = build_dns_query(&key) {
                    for provider in ["8.8.8.8", "1.1.1.1"] {
                        let q = q.clone();
                        if let Ok(Ok(Some((resolved, ttl)))) = timeout(
                            DOH_TIMEOUT,
                            tokio::task::spawn_blocking(move || query_doh_provider(provider, &q)),
                        ).await {
                            break 'resolve (resolved, ttl, true);
                        }
                    }
                }
                let mut ips = Vec::new();
                if let Ok(Ok(addrs)) = timeout(DOH_TIMEOUT, tokio::net::lookup_host((key.as_str(), 0))).await {
                    for ip in addrs.filter_map(|a| match a {
                        SocketAddr::V4(v) if is_global_ipv4(*v.ip()) => Some(*v.ip()),
                        _ => None,
                    }) {
                        if !ips.contains(&ip) { ips.push(ip); }
                    }
                }
                (ips, MAX_DNS_TTL, false)
            };

            if from_doh {
                if let Ok(mut cache) = dns_cache().lock() {
                    cache.insert(key, ips.clone(), ttl_secs, Instant::now());
                }
            }
            let _ = tx.send(Some(ips.clone()));
            ips
        }
    }
}

fn configure_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let ka = tcp_keepalive { onoff: 1, keepalivetime: 30_000, keepaliveinterval: 10_000 };
    let mut bytes = 0u32;
    unsafe {
        WSAIoctl(
            stream.as_raw_socket() as _,
            SIO_KEEPALIVE_VALS,
            &ka as *const _ as _,
            std::mem::size_of::<tcp_keepalive>() as u32,
            null_mut(),
            0,
            &mut bytes,
            null_mut(),
            None,
        );
    }
}

async fn dial_staggered(ips: &[Ipv4Addr], port: u16) -> Option<TcpStream> {
    let mut set = JoinSet::new();
    let mut rest = ips.iter();
    let spawn_dial = |set: &mut JoinSet<Option<TcpStream>>, ip| {
        set.spawn(async move {
            timeout(Duration::from_secs(4), TcpStream::connect(SocketAddr::from((ip, port)))).await.ok()?.ok()
        });
    };
    if let Some(&ip) = rest.next() {
        spawn_dial(&mut set, ip);
    }
    while !set.is_empty() {
        let stagger = sleep(Duration::from_millis(250));
        tokio::pin!(stagger);
        tokio::select! {
            Some(res) = set.join_next() => match res {
                Ok(Some(stream)) => {
                    configure_socket(&stream);
                    return Some(stream);
                }
                _ => if let Some(&ip) = rest.next() { spawn_dial(&mut set, ip); }
            },
            _ = &mut stagger, if !rest.as_slice().is_empty() => {
                if let Some(&ip) = rest.next() { spawn_dial(&mut set, ip); }
            }
        }
    }
    None
}

async fn connect_upstream(host: &str, port: u16) -> Option<TcpStream> {
    let mut tried = HashSet::new();
    for bypass_cache in [false, true] {
        let new_ips: Vec<Ipv4Addr> = resolve_host(host, bypass_cache)
            .await
            .into_iter()
            .filter(|ip| is_global_ipv4(*ip) && tried.insert(*ip))
            .collect();
        if let Some(stream) = dial_staggered(&new_ips, port).await {
            return Some(stream);
        }
    }
    None
}

// --- Async SplitProxy Core ---

enum ParsedRequest {
    ServePac,
    Connect { host: String, port: u16 },
    PlainHttp { host: String, port: u16, rewritten_head: Vec<u8>, content_length: u64 },
    ErrorResponse(&'static [u8]),
}

const HTTP_400: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_403: &[u8] = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_404: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_501: &[u8] = b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_502: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

fn parse_http_request(head: &str, pac_path: &str) -> ParsedRequest {
    let mut lines = head.split("\r\n");
    let Some(req_line) = lines.next() else {
        return ParsedRequest::ErrorResponse(HTTP_400);
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(target), Some(version), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return ParsedRequest::ErrorResponse(HTTP_400);
    };
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return ParsedRequest::ErrorResponse(HTTP_400);
    }
    if method.eq_ignore_ascii_case("GET") && target == pac_path {
        return ParsedRequest::ServePac;
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((raw_host, port)) = split_host_port_strict(target, 443) else {
            return ParsedRequest::ErrorResponse(HTTP_400);
        };
        return match normalize_and_validate_steam_host(raw_host) {
            Some(host) if port == 443 => ParsedRequest::Connect { host, port },
            _ => ParsedRequest::ErrorResponse(HTTP_403),
        };
    }

    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return ParsedRequest::ErrorResponse(HTTP_400);
    }
    if target.starts_with('/') {
        return ParsedRequest::ErrorResponse(HTTP_404);
    }
    let Some(after_scheme) = target.get(..7).filter(|s| s.eq_ignore_ascii_case("http://")).map(|_| &target[7..]) else {
        return ParsedRequest::ErrorResponse(HTTP_400);
    };
    let without_frag = after_scheme.split_once('#').map_or(after_scheme, |(a, _)| a);
    let (authority, suffix) = without_frag.split_at(without_frag.find(['/', '?']).unwrap_or(without_frag.len()));
    if authority.contains('@') {
        return ParsedRequest::ErrorResponse(HTTP_400);
    }
    let Some((raw_host, port)) = split_host_port_strict(authority, 80) else {
        return ParsedRequest::ErrorResponse(HTTP_400);
    };
    let Some(host) = normalize_and_validate_steam_host(raw_host).filter(|_| port == 80) else {
        return ParsedRequest::ErrorResponse(HTTP_403);
    };

    let mut raw_headers = Vec::new();
    let mut conn_tokens = Vec::new();
    let mut content_length: Option<u64> = None;
    let mut has_te = false;

    for line in lines {
        if line.is_empty() || line.starts_with([' ', '\t']) || line.contains(['\r', '\n']) {
            return ParsedRequest::ErrorResponse(HTTP_400);
        }
        let Some((name, val)) = line.split_once(':') else {
            return ParsedRequest::ErrorResponse(HTTP_400);
        };
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
            return ParsedRequest::ErrorResponse(HTTP_400);
        }
        let val_trim = val.trim();
        let nl = name.to_ascii_lowercase();
        match nl.as_str() {
            "connection" | "proxy-connection" => conn_tokens.extend(
                val_trim.split(',').map(|t| t.trim().to_ascii_lowercase()).filter(|t| !t.is_empty()),
            ),
            "content-length" => {
                let Some(cl) = val_trim.parse::<u64>().ok().filter(|_| content_length.is_none() && val_trim.bytes().all(|b| b.is_ascii_digit())) else {
                    return ParsedRequest::ErrorResponse(HTTP_400);
                };
                content_length = Some(cl);
            }
            "transfer-encoding" => has_te = true,
            "host" => {
                let Some((hh, hp)) = split_host_port_strict(val_trim, 80) else {
                    return ParsedRequest::ErrorResponse(HTTP_400);
                };
                if hp != 80 || !hh.eq_ignore_ascii_case(&host) {
                    return ParsedRequest::ErrorResponse(HTTP_400);
                }
            }
            _ => {}
        }
        raw_headers.push((name, val_trim, nl));
    }

    if has_te {
        return ParsedRequest::ErrorResponse(if content_length.is_some() { HTTP_400 } else { HTTP_501 });
    }

    let lead = if suffix.is_empty() || suffix.starts_with('?') { "/" } else { "" };
    let mut rewritten = format!(
        "{method} {lead}{suffix} {version}\r\nHost: {host}\r\nConnection: close\r\n"
    ).into_bytes();

    const HOP_BY_HOP: [&str; 9] = [
        "host", "connection", "proxy-connection", "keep-alive",
        "proxy-authenticate", "proxy-authorization", "te", "trailer", "upgrade",
    ];
    for (name, val, nl) in raw_headers {
        if HOP_BY_HOP.contains(&nl.as_str()) || conn_tokens.contains(&nl) {
            continue;
        }
        rewritten.extend_from_slice(name.as_bytes());
        rewritten.extend_from_slice(b": ");
        rewritten.extend_from_slice(val.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    rewritten.extend_from_slice(b"\r\n");

    ParsedRequest::PlainHttp {
        host,
        port: 80,
        rewritten_head: rewritten,
        content_length: content_length.unwrap_or(0),
    }
}

enum TunnelMode {
    Bidirectional,
    PlainHttpBodyRemaining(u64),
}

async fn read_request_head(client: &mut TcpStream) -> Option<(Vec<u8>, usize)> {
    let mut buf = Vec::with_capacity(2048);
    let mut scan_from = 0usize;
    loop {
        read_more(client, &mut buf, 16384).await?;
        if let Some(pos) = buf[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            return Some((buf, scan_from + pos));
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
            let need = (5 + (((first[3] as usize) << 8) | (first[4] as usize))).min(MAX_CLIENT_HELLO_BYTES);
            while first.len() < need && read_more(client, first, need).await.is_some() {}
        }
    }
    !first.is_empty()
}

async fn handshake(
    mut client: TcpStream,
    pac_path: &str,
    pac_response: &[u8],
) -> Option<(TcpStream, TcpStream, TunnelMode)> {
    configure_socket(&client);
    let (mut buf, header_end) = timeout(HANDSHAKE_TIMEOUT, read_request_head(&mut client)).await.ok()??;
    let parsed = std::str::from_utf8(&buf[..header_end])
        .map_or(ParsedRequest::ErrorResponse(HTTP_400), |h| parse_http_request(h, pac_path));

    let mut rest = buf.split_off(header_end + 4);
    drop(buf);

    match parsed {
        ParsedRequest::ServePac => {
            let _ = client.write_all(pac_response).await;
            None
        }
        ParsedRequest::ErrorResponse(resp) => {
            let _ = client.write_all(resp).await;
            None
        }
        ParsedRequest::PlainHttp { host, port, rewritten_head, content_length } => {
            if rest.len() as u64 > content_length {
                let _ = client.write_all(HTTP_400).await;
                return None;
            }
            let Some(mut server) = connect_upstream(&host, port).await else {
                let _ = client.write_all(HTTP_502).await;
                return None;
            };
            server.write_all(&rewritten_head).await.ok()?;
            if !rest.is_empty() {
                server.write_all(&rest).await.ok()?;
            }
            Some((client, server, TunnelMode::PlainHttpBodyRemaining(content_length - rest.len() as u64)))
        }
        ParsedRequest::Connect { host, port } => {
            let Some(mut server) = connect_upstream(&host, port).await else {
                let _ = client.write_all(HTTP_502).await;
                return None;
            };
            client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.ok()?;
            if !matches!(timeout(HANDSHAKE_TIMEOUT, read_initial_tls_hello(&mut client, &mut rest)).await, Ok(true)) {
                return None;
            }
            let split = usize::from(rest[0] == 0x16 && rest.len() >= 5);
            if split == 1 {
                server.write_all(&rest[..1]).await.ok()?;
                sleep(Duration::from_millis(5)).await;
            }
            server.write_all(&rest[split..]).await.ok()?;
            Some((client, server, TunnelMode::Bidirectional))
        }
    }
}

async fn relay_with_idle_timeout(
    mut client: TcpStream,
    mut server: TcpStream,
    mode: TunnelMode,
    idle_limit: Duration,
) {
    let mut c2s_buf = vec![0u8; 8192];
    let mut s2c_buf = vec![0u8; 8192];
    let mut c2s_limit = match mode {
        TunnelMode::Bidirectional => u64::MAX,
        TunnelMode::PlainHttpBodyRemaining(rem) => rem,
    };
    let mut c2s_open = c2s_limit > 0;
    let mut s2c_open = true;
    let mut deadline = TokioInstant::now() + idle_limit;

    while c2s_open || s2c_open {
        let timer = sleep_until(deadline);
        tokio::pin!(timer);
        tokio::select! {
            res = client.read(&mut c2s_buf[..(c2s_limit.min(8192) as usize)]), if c2s_open => match res {
                Ok(0) | Err(_) => { c2s_open = false; let _ = server.shutdown().await; }
                Ok(n) => {
                    deadline = TokioInstant::now() + idle_limit;
                    if server.write_all(&c2s_buf[..n]).await.is_err() { break; }
                    if c2s_limit != u64::MAX {
                        c2s_limit -= n as u64;
                        c2s_open = c2s_limit > 0;
                    }
                }
            },
            res = server.read(&mut s2c_buf), if s2c_open => match res {
                Ok(0) | Err(_) => { s2c_open = false; let _ = client.shutdown().await; }
                Ok(n) => {
                    deadline = TokioInstant::now() + idle_limit;
                    if client.write_all(&s2c_buf[..n]).await.is_err() { break; }
                }
            },
            _ = &mut timer => break,
        }
    }
}

async fn handle_client(client: TcpStream, pac_path: Arc<str>, pac_response: Arc<[u8]>) {
    if let Some((c, s, mode)) = handshake(client, &pac_path, &pac_response).await {
        relay_with_idle_timeout(c, s, mode, Duration::from_secs(300)).await;
    }
}

async fn run_proxy(
    listener: TcpListener,
    pac_path: Arc<str>,
    pac_response: Arc<[u8]>,
    mut shutdown_rx: oneshot::Receiver<()>,
) {
    let limiter = Arc::new(Semaphore::new(512));
    loop {
        tokio::select! {
            _ = &mut shutdown_rx => break,
            res = listener.accept() => {
                let Ok((stream, _)) = res else {
                    sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let Ok(permit) = limiter.clone().try_acquire_owned() else {
                    continue;
                };
                let (path, resp) = (pac_path.clone(), pac_response.clone());
                tokio::spawn(async move {
                    handle_client(stream, path, resp).await;
                    drop(permit);
                });
            }
        }
    }
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("--install") => { let _ = install_autostart(); return; }
        Some("--uninstall") => { uninstall_autostart(); return; }
        Some("--stop") => { signal_stop(); return; }
        _ => {}
    }

    let (_mutex, stop_event) = unsafe {
        let m = Handle(CreateMutexW(null(), 1, wide(MUTEX_NAME).as_ptr()));
        if m.0.is_null() || GetLastError() == ERROR_ALREADY_EXISTS {
            return;
        }
        let ev = Handle(CreateEventW(null(), 1, 0, wide(STOP_EVENT_NAME).as_ptr()));
        if ev.0.is_null() || GetLastError() == ERROR_ALREADY_EXISTS {
            return;
        }
        (m, ev)
    };

    let Ok(pac_path) = generate_pac_path() else { return; };
    let pac_path: Arc<str> = Arc::from(pac_path);

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<io::Result<u16>>();
    let worker_pac_path = pac_path.clone();

    let worker = thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio runtime");
        rt.block_on(async move {
            let (listener, port) = match TcpListener::bind(("127.0.0.1", 0))
                .await
                .and_then(|l| l.local_addr().map(|a| (l, a.port())))
            {
                Ok(v) => v,
                Err(e) => { let _ = ready_tx.send(Err(e)); return; }
            };
            let _ = ready_tx.send(Ok(port));
            run_proxy(listener, worker_pac_path, build_pac_response(port), shutdown_rx).await;
        });
    });

    if let Ok(Ok(port)) = ready_rx.recv() {
        if enable_pac_proxy(port, &pac_path).is_ok() {
            let default_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                restore_proxy();
                default_hook(info);
            }));
            let _restore_guard = RestoreGuard;
            wait_for_shutdown(stop_event.0, port);
        }
    }

    let _ = shutdown_tx.send(());
    let _ = worker.join();
}

