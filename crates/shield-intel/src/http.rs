use crate::error::{IntelError, Result};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
    WinHttpOpenRequest, WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData,
    WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
};

struct WinHttpHandle(*mut core::ffi::c_void);
impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                WinHttpCloseHandle(self.0);
            }
        }
    }
}

pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Lightweight synchronous HTTPS client backed by Windows `winhttp.dll`
/// (zero extra TLS dependencies, honors Windows proxy and OS cert store).
pub struct WinHttpClient {
    user_agent: Vec<u16>,
    timeout_ms: i32,
}

impl Default for WinHttpClient {
    fn default() -> Self {
        Self {
            user_agent: to_wide("ShieldOS-Intel/0.1"),
            timeout_ms: 4000,
        }
    }
}

impl WinHttpClient {
    pub fn with_timeout_ms(timeout_ms: i32) -> Self {
        Self {
            timeout_ms,
            ..Self::default()
        }
    }

    pub fn get(&self, url: &str, headers: &[(&str, &str)], max_bytes: usize) -> Result<HttpResponse> {
        self.request("GET", url, headers, None, max_bytes)
    }

    pub fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        max_bytes: usize,
    ) -> Result<HttpResponse> {
        self.request("POST", url, headers, Some(body), max_bytes)
    }

    fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        max_bytes: usize,
    ) -> Result<HttpResponse> {
        let (https, host, port, path) = parse_url(url)?;

        let session = unsafe {
            WinHttpOpen(
                self.user_agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                std::ptr::null(),
                std::ptr::null(),
                0,
            )
        };
        if session.is_null() {
            return Err(last_err("WinHttpOpen"));
        }
        let session = WinHttpHandle(session);

        unsafe {
            WinHttpSetTimeouts(
                session.0,
                self.timeout_ms,
                self.timeout_ms,
                self.timeout_ms,
                self.timeout_ms,
            );
        }

        let host_w = to_wide(&host);
        let connect = unsafe { WinHttpConnect(session.0, host_w.as_ptr(), port, 0) };
        if connect.is_null() {
            return Err(last_err("WinHttpConnect"));
        }
        let connect = WinHttpHandle(connect);

        let method_w = to_wide(method);
        let path_w = to_wide(&path);
        let flags = if https { WINHTTP_FLAG_SECURE } else { 0 };
        let req = unsafe {
            WinHttpOpenRequest(
                connect.0,
                method_w.as_ptr(),
                path_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                flags,
            )
        };
        if req.is_null() {
            return Err(last_err("WinHttpOpenRequest"));
        }
        let req = WinHttpHandle(req);

        let header_block = if headers.is_empty() {
            None
        } else {
            let joined = headers
                .iter()
                .map(|(k, v)| format!("{k}: {v}\r\n"))
                .collect::<String>();
            Some(to_wide(&joined))
        };

        let (hdr_ptr, hdr_len) = match &header_block {
            Some(w) => (w.as_ptr(), (w.len() - 1) as u32),
            None => (std::ptr::null(), 0),
        };
        let (body_ptr, body_len) = match body {
            Some(b) => (b.as_ptr().cast::<core::ffi::c_void>(), b.len() as u32),
            None => (std::ptr::null(), 0),
        };

        let sent = unsafe {
            WinHttpSendRequest(req.0, hdr_ptr, hdr_len, body_ptr, body_len, body_len, 0)
        };
        if sent == 0 {
            return Err(last_err("WinHttpSendRequest"));
        }

        let recv = unsafe { WinHttpReceiveResponse(req.0, std::ptr::null_mut()) };
        if recv == 0 {
            return Err(last_err("WinHttpReceiveResponse"));
        }

        let mut status_code: u32 = 0;
        let mut status_size: u32 = std::mem::size_of::<u32>() as u32;
        unsafe {
            WinHttpQueryHeaders(
                req.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                std::ptr::null(),
                (&mut status_code as *mut u32).cast(),
                &mut status_size,
                std::ptr::null_mut(),
            );
        }

        let mut out = Vec::new();
        loop {
            let mut avail: u32 = 0;
            if unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) } == 0 {
                return Err(last_err("WinHttpQueryDataAvailable"));
            }
            if avail == 0 {
                break;
            }
            let remaining = max_bytes.saturating_sub(out.len());
            if remaining == 0 {
                break;
            }
            let to_read = (avail as usize).min(remaining).min(64 * 1024);
            let mut chunk = vec![0u8; to_read];
            let mut read_bytes: u32 = 0;
            if unsafe {
                WinHttpReadData(
                    req.0,
                    chunk.as_mut_ptr().cast(),
                    to_read as u32,
                    &mut read_bytes,
                )
            } == 0
            {
                return Err(last_err("WinHttpReadData"));
            }
            if read_bytes == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..read_bytes as usize]);
        }

        Ok(HttpResponse {
            status: status_code as u16,
            body: out,
        })
    }
}

fn parse_url(url: &str) -> Result<(bool, String, u16, String)> {
    let (https, rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err(IntelError::InvalidUrl(url.to_string()));
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rfind(':') {
        Some(idx) => {
            let p = authority[idx + 1..]
                .parse::<u16>()
                .map_err(|_| IntelError::InvalidUrl(url.to_string()))?;
            (&authority[..idx], p)
        }
        None => (authority, default_port),
    };
    if host.is_empty() {
        return Err(IntelError::InvalidUrl(url.to_string()));
    }
    Ok((https, host.to_string(), port, path.to_string()))
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn last_err(op: &'static str) -> IntelError {
    IntelError::Http {
        op,
        code: unsafe { GetLastError() },
    }
}
