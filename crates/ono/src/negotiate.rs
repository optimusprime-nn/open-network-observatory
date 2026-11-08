//! Windows integrated sign-in: HTTP Negotiate (SPNEGO) through the Windows
//! security support provider interface (SSPI). Kerberos when the browser
//! and ONO's service account are in a domain; NTLM only when allowed.
//!
//! Only available when ONO runs on Windows; elsewhere every handshake is
//! refused (the config validation says so first).

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

/// Who signed in, as Windows reports it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    /// "DOMAIN\user".
    pub name: String,
    /// The user's SID, e.g. "S-1-5-21-...-1104" (stable across renames).
    pub sid: String,
    /// The user's enabled groups, each as "DOMAIN\Group" (or "Group") and
    /// as its SID.
    pub groups: Vec<String>,
    /// "Kerberos" or "NTLM".
    pub package: String,
}

impl Identity {
    /// User names to try for a new ONO account: "user", then "user@domain".
    pub fn account_names(&self) -> Vec<String> {
        match self.name.split_once('\\') {
            Some((domain, user)) => vec![
                user.to_ascii_lowercase(),
                format!("{}@{}", user, domain).to_ascii_lowercase(),
            ],
            None => vec![self.name.to_ascii_lowercase()],
        }
    }
}

/// Whether one of `groups` (names and SIDs from [`Identity`]) is `wanted`:
/// a SID ("S-1-5-..."), "DOMAIN\Group", or just the group name. Case is
/// ignored.
pub fn group_matches(groups: &[String], wanted: &str) -> bool {
    let wanted = wanted.trim();
    if wanted.is_empty() {
        return false;
    }
    groups.iter().any(|g| {
        if wanted.contains('\\') || is_sid(wanted) {
            g.eq_ignore_ascii_case(wanted)
        } else {
            !is_sid(g)
                && g.rsplit('\\')
                    .next()
                    .is_some_and(|n| n.eq_ignore_ascii_case(wanted))
        }
    })
}

fn is_sid(s: &str) -> bool {
    s.len() > 4 && s[..4].eq_ignore_ascii_case("S-1-")
}

/// Whether `groups` include any of `wanted`.
pub fn in_any(groups: &[String], wanted: &[String]) -> bool {
    wanted.iter().any(|w| group_matches(groups, w))
}

/// One step of a handshake.
pub enum Step {
    /// Send this token back in `WWW-Authenticate: Negotiate` and wait for
    /// the browser's next one (NTLM takes two round trips).
    Continue(Vec<u8>),
    /// Authenticated; the optional token completes mutual authentication.
    Done(Identity, Vec<u8>),
}

/// Handshakes in progress, by browser connection (NTLM's second leg comes
/// on the same connection).
#[derive(Default)]
pub struct Handshakes {
    pending: Mutex<HashMap<SocketAddr, (imp::Context, Instant)>>,
}

/// A handshake not finished within this is dropped.
const PENDING_FOR: Duration = Duration::from_secs(60);
/// Most handshakes in progress at once.
const MAX_PENDING: usize = 1024;
/// Largest token accepted from a browser (Kerberos tickets with many groups
/// can be large; HTTP headers rarely allow more than 64 KiB).
pub const MAX_TOKEN: usize = 64 * 1024;

impl Handshakes {
    /// Feed the browser's token for the connection from `peer`. Blocking:
    /// Windows may ask a domain controller.
    pub fn step(&self, peer: SocketAddr, token: &[u8]) -> Result<Step, String> {
        if token.is_empty() || token.len() > MAX_TOKEN {
            return Err("empty or oversized Negotiate token".into());
        }
        let existing = self.pending.lock().ok().and_then(|mut p| {
            p.retain(|_, (_, at)| at.elapsed() < PENDING_FOR);
            p.remove(&peer)
        });
        let mut ctx = match existing {
            Some((c, _)) => c,
            None => imp::Context::server()?,
        };
        let (done, out) = ctx.accept(token)?;
        if done {
            return Ok(Step::Done(ctx.identity()?, out));
        }
        if let Ok(mut p) = self.pending.lock() {
            if p.len() >= MAX_PENDING {
                return Err("too many Windows sign-ins in progress".into());
            }
            p.insert(peer, (ctx, Instant::now()));
        }
        Ok(Step::Continue(out))
    }
}

/// Whether this build can do Windows sign-in.
pub fn available() -> bool {
    cfg!(windows)
}

#[cfg(windows)]
mod imp {
    use super::Identity;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE, LocalFree, SEC_E_OK, SEC_I_CONTINUE_NEEDED},
        Security::{
            Authentication::Identity::{
                ASC_REQ_CONNECTION, AcceptSecurityContext, AcquireCredentialsHandleW,
                DeleteSecurityContext, FreeContextBuffer, FreeCredentialsHandle,
                QueryContextAttributesW, QuerySecurityContextToken, SECBUFFER_TOKEN,
                SECBUFFER_VERSION, SECPKG_ATTR_NAMES, SECPKG_ATTR_NEGOTIATION_INFO,
                SECPKG_CRED_INBOUND, SECPKG_CRED_OUTBOUND, SECURITY_NATIVE_DREP, SecBuffer,
                SecBufferDesc, SecPkgContext_NamesW, SecPkgContext_NegotiationInfoW,
            },
            Authorization::ConvertSidToStringSidW,
            Credentials::SecHandle,
            GetTokenInformation, LookupAccountSidW, PSID, SID_AND_ATTRIBUTES, SID_NAME_USE,
            TOKEN_GROUPS, TOKEN_USER, TokenGroups, TokenUser,
        },
    };

    const SE_GROUP_ENABLED: u32 = 0x4;
    const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;
    const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;
    /// Groups looked at per user.
    const MAX_GROUPS: usize = 1024;
    /// Output buffer for a token ONO sends (Negotiate's maximum is 48 KiB).
    const OUT_TOKEN: usize = 48 * 1024;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// SAFETY: `p` is null or points to a NUL-terminated UTF-16 string.
    unsafe fn from_wide(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut n = 0;
        // SAFETY: as the caller promises, the string ends with a NUL.
        while unsafe { *p.add(n) } != 0 && n < 4096 {
            n += 1;
        }
        // SAFETY: the n units before the NUL are readable.
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
    }

    fn sspi_error(call: &str, r: i32) -> String {
        format!("{call}: 0x{:08x}", r as u32)
    }

    struct Cred(SecHandle);

    impl Cred {
        fn acquire(outbound: bool) -> Result<Self, String> {
            let package = wide("Negotiate");
            let mut h = SecHandle::default();
            let mut expiry = 0i64;
            // SAFETY: all pointers are valid for the call; the handle is
            // written on success and freed in Drop.
            let r = unsafe {
                AcquireCredentialsHandleW(
                    std::ptr::null(),
                    package.as_ptr(),
                    if outbound {
                        SECPKG_CRED_OUTBOUND
                    } else {
                        SECPKG_CRED_INBOUND
                    },
                    std::ptr::null(),
                    std::ptr::null(),
                    None,
                    std::ptr::null(),
                    &mut h,
                    &mut expiry,
                )
            };
            if r != SEC_E_OK {
                return Err(sspi_error("AcquireCredentialsHandle", r));
            }
            Ok(Self(h))
        }
    }

    impl Drop for Cred {
        fn drop(&mut self) {
            // SAFETY: the handle was acquired and is freed once.
            unsafe { FreeCredentialsHandle(&self.0) };
        }
    }

    /// One side of a Negotiate handshake.
    pub struct Context {
        cred: Cred,
        h: SecHandle,
        started: bool,
    }

    // SAFETY: SSPI handles are plain values usable from any thread; a
    // context is only ever used by one thread at a time (behind a Mutex or
    // owned by one handshake step).
    unsafe impl Send for Context {}

    impl Drop for Context {
        fn drop(&mut self) {
            if self.started {
                // SAFETY: the context was created and is deleted once.
                unsafe { DeleteSecurityContext(&self.h) };
            }
        }
    }

    fn token_buffers(input: &[u8], out: &mut [u8]) -> (SecBuffer, SecBuffer) {
        (
            SecBuffer {
                cbBuffer: input.len() as u32,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: input.as_ptr() as *mut _,
            },
            SecBuffer {
                cbBuffer: out.len() as u32,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: out.as_mut_ptr().cast(),
            },
        )
    }

    impl Context {
        pub fn server() -> Result<Self, String> {
            Ok(Self {
                cred: Cred::acquire(false)?,
                h: SecHandle::default(),
                started: false,
            })
        }

        /// A client for the current Windows user (tests sign in with it).
        #[cfg(test)]
        pub fn client() -> Result<Self, String> {
            Ok(Self {
                cred: Cred::acquire(true)?,
                h: SecHandle::default(),
                started: false,
            })
        }

        /// Server side: the browser's token in, (done, token to send) out.
        pub fn accept(&mut self, input: &[u8]) -> Result<(bool, Vec<u8>), String> {
            let mut out = vec![0u8; OUT_TOKEN];
            let (mut inb, mut outb) = token_buffers(input, &mut out);
            let indesc = SecBufferDesc {
                ulVersion: SECBUFFER_VERSION,
                cBuffers: 1,
                pBuffers: &mut inb,
            };
            let mut outdesc = SecBufferDesc {
                ulVersion: SECBUFFER_VERSION,
                cBuffers: 1,
                pBuffers: &mut outb,
            };
            let (mut attrs, mut expiry) = (0u32, 0i64);
            let previous = if self.started {
                &self.h as *const SecHandle
            } else {
                std::ptr::null()
            };
            let mut next = self.h;
            // SAFETY: buffers and handles outlive the call; on the first call
            // there is no previous context.
            let r = unsafe {
                AcceptSecurityContext(
                    &self.cred.0,
                    previous,
                    &indesc,
                    ASC_REQ_CONNECTION,
                    SECURITY_NATIVE_DREP,
                    &mut next,
                    &mut outdesc,
                    &mut attrs,
                    &mut expiry,
                )
            };
            let len = outb.cbBuffer as usize;
            match r {
                SEC_E_OK | SEC_I_CONTINUE_NEEDED => {
                    self.h = next;
                    self.started = true;
                    out.truncate(len.min(OUT_TOKEN));
                    Ok((r == SEC_E_OK, out))
                }
                e => Err(sspi_error("AcceptSecurityContext", e)),
            }
        }

        /// Client side, for tests: the server's token in (none at first).
        #[cfg(test)]
        pub fn initialize(
            &mut self,
            target: &str,
            input: Option<&[u8]>,
        ) -> Result<(bool, Vec<u8>), String> {
            use windows_sys::Win32::Security::Authentication::Identity::{
                ISC_REQ_CONNECTION, InitializeSecurityContextW,
            };
            let target = wide(target);
            let mut out = vec![0u8; OUT_TOKEN];
            let input = input.unwrap_or(&[]);
            let (mut inb, mut outb) = token_buffers(input, &mut out);
            let indesc = SecBufferDesc {
                ulVersion: SECBUFFER_VERSION,
                cBuffers: 1,
                pBuffers: &mut inb,
            };
            let mut outdesc = SecBufferDesc {
                ulVersion: SECBUFFER_VERSION,
                cBuffers: 1,
                pBuffers: &mut outb,
            };
            let (mut attrs, mut expiry) = (0u32, 0i64);
            let previous = if self.started {
                &self.h as *const SecHandle
            } else {
                std::ptr::null()
            };
            let mut next = self.h;
            // SAFETY: as in `accept`.
            let r = unsafe {
                InitializeSecurityContextW(
                    &self.cred.0,
                    previous,
                    target.as_ptr(),
                    ISC_REQ_CONNECTION,
                    0,
                    SECURITY_NATIVE_DREP,
                    if self.started {
                        &indesc
                    } else {
                        std::ptr::null()
                    },
                    0,
                    &mut next,
                    &mut outdesc,
                    &mut attrs,
                    &mut expiry,
                )
            };
            let len = outb.cbBuffer as usize;
            match r {
                SEC_E_OK | SEC_I_CONTINUE_NEEDED => {
                    self.h = next;
                    self.started = true;
                    out.truncate(len.min(OUT_TOKEN));
                    Ok((r == SEC_E_OK, out))
                }
                e => Err(sspi_error("InitializeSecurityContext", e)),
            }
        }

        /// The signed-in user, after the server side is done.
        pub fn identity(&self) -> Result<Identity, String> {
            // SAFETY: the context is complete; every buffer SSPI returns is
            // freed with FreeContextBuffer, the token handle with
            // CloseHandle.
            unsafe {
                let mut info = SecPkgContext_NegotiationInfoW::default();
                let package = if QueryContextAttributesW(
                    &self.h,
                    SECPKG_ATTR_NEGOTIATION_INFO,
                    (&mut info as *mut SecPkgContext_NegotiationInfoW).cast(),
                ) == SEC_E_OK
                    && !info.PackageInfo.is_null()
                {
                    let name = from_wide((*info.PackageInfo).Name);
                    FreeContextBuffer(info.PackageInfo.cast());
                    name
                } else {
                    String::new()
                };
                let mut names = SecPkgContext_NamesW::default();
                let r = QueryContextAttributesW(
                    &self.h,
                    SECPKG_ATTR_NAMES,
                    (&mut names as *mut SecPkgContext_NamesW).cast(),
                );
                if r != SEC_E_OK {
                    return Err(sspi_error("QueryContextAttributes(names)", r));
                }
                let name = from_wide(names.sUserName);
                FreeContextBuffer(names.sUserName.cast());

                let mut token: HANDLE = std::ptr::null_mut();
                let r = QuerySecurityContextToken(&self.h, &mut token);
                if r != SEC_E_OK {
                    return Err(sspi_error("QuerySecurityContextToken", r));
                }
                let user = token_info(token, TokenUser);
                let groups = token_info(token, TokenGroups);
                CloseHandle(token);
                let user = user.ok_or("the user's SID could not be read")?;
                let sid = sid_string((*(user.as_ptr() as *const TOKEN_USER)).User.Sid)
                    .ok_or("the user's SID could not be read")?;
                let mut out = Vec::new();
                if let Some(g) = groups {
                    let list = &*(g.as_ptr() as *const TOKEN_GROUPS);
                    let entries = std::slice::from_raw_parts(
                        std::ptr::addr_of!(list.Groups).cast::<SID_AND_ATTRIBUTES>(),
                        list.GroupCount as usize,
                    );
                    for e in entries.iter().take(MAX_GROUPS) {
                        if e.Attributes & SE_GROUP_ENABLED == 0
                            || e.Attributes & SE_GROUP_USE_FOR_DENY_ONLY != 0
                            || e.Attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID
                        {
                            continue;
                        }
                        if let Some(s) = sid_string(e.Sid) {
                            out.push(s);
                        }
                        if let Some(n) = account_name(e.Sid) {
                            out.push(n);
                        }
                    }
                }
                Ok(Identity {
                    name,
                    sid,
                    groups: out,
                    package,
                })
            }
        }
    }

    /// A token information class, in a buffer aligned for its structure.
    ///
    /// SAFETY: `token` is a valid token handle.
    unsafe fn token_info(token: HANDLE, class: i32) -> Option<Vec<u64>> {
        let mut len = 0u32;
        // SAFETY: a size query with no buffer.
        unsafe { GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut len) };
        if len == 0 || len > 1 << 20 {
            return None;
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: the buffer holds `len` bytes.
        let ok =
            unsafe { GetTokenInformation(token, class, buf.as_mut_ptr().cast(), len, &mut len) };
        (ok != 0).then_some(buf)
    }

    /// SAFETY: `sid` points to a valid SID.
    unsafe fn sid_string(sid: PSID) -> Option<String> {
        let mut p: *mut u16 = std::ptr::null_mut();
        // SAFETY: Windows allocates the string; it is freed with LocalFree.
        unsafe {
            if ConvertSidToStringSidW(sid, &mut p) == 0 {
                return None;
            }
            let s = from_wide(p);
            LocalFree(p.cast());
            Some(s)
        }
    }

    /// "DOMAIN\Name" (or "Name" for well-known groups without a domain).
    ///
    /// SAFETY: `sid` points to a valid SID.
    unsafe fn account_name(sid: PSID) -> Option<String> {
        let mut name = [0u16; 256];
        let mut domain = [0u16; 256];
        let (mut nl, mut dl) = (name.len() as u32, domain.len() as u32);
        let mut kind: SID_NAME_USE = 0;
        // SAFETY: both buffers hold the lengths passed.
        let ok = unsafe {
            LookupAccountSidW(
                std::ptr::null(),
                sid,
                name.as_mut_ptr(),
                &mut nl,
                domain.as_mut_ptr(),
                &mut dl,
                &mut kind,
            )
        };
        if ok == 0 {
            return None;
        }
        let n = String::from_utf16_lossy(&name[..nl as usize]);
        let d = String::from_utf16_lossy(&domain[..dl as usize]);
        Some(if d.is_empty() { n } else { format!("{d}\\{n}") })
    }
}

#[cfg(not(windows))]
mod imp {
    use super::Identity;

    pub struct Context;

    impl Context {
        pub fn server() -> Result<Self, String> {
            Err("Windows sign-in needs ONO running on Windows".into())
        }

        pub fn accept(&mut self, _input: &[u8]) -> Result<(bool, Vec<u8>), String> {
            Err("Windows sign-in needs ONO running on Windows".into())
        }

        pub fn identity(&self) -> Result<Identity, String> {
            Err("Windows sign-in needs ONO running on Windows".into())
        }
    }
}

#[cfg(all(test, windows))]
pub(crate) use imp::Context;

#[cfg(test)]
mod tests;
