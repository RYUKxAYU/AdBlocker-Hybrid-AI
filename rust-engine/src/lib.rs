pub mod default_rules;
pub mod engine;
pub mod parser;

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::ptr;
use std::sync::{Arc, RwLock};

use engine::{CheckResult, FilterEngine};

pub const ERR_OK: i32 = 0;
pub const ERR_INVALID_HANDLE: i32 = -1;
pub const ERR_INVALID_UTF8: i32 = -2;
pub const ERR_IO_OR_PARSE: i32 = -3;
pub const ERR_LOCK_POISONED: i32 = -4;
pub const ERR_PANIC: i32 = -99;

/// Opaque thread-safe FFI handle owned by the caller and freed via `free_engine`.
pub struct EngineHandle {
    inner: Arc<RwLock<FilterEngine>>,
}

/// Initializes a new thread-safe filter engine handle.
///
/// - If `rules_path` is `NULL` or `""`, initializes with built-in default rules.
/// - Otherwise loads rules from the specified file or directory.
/// - Returns `NULL` on invalid UTF-8, I/O error, or caught panic.
#[no_mangle]
pub extern "C" fn init_engine(rules_path: *const c_char) -> *mut EngineHandle {
    catch_unwind(AssertUnwindSafe(|| {
        let path_opt = match c_str_to_optional_str(rules_path) {
            Ok(v) => v,
            Err(_) => return ptr::null_mut(),
        };

        let engine = match path_opt {
            None => FilterEngine::from_defaults(),
            Some(path_str) => match FilterEngine::from_path(Path::new(path_str)) {
                Ok(eng) => eng,
                Err(_) => return ptr::null_mut(),
            },
        };

        let handle = Box::new(EngineHandle {
            inner: Arc::new(RwLock::new(engine)),
        });
        Box::into_raw(handle)
    }))
    .unwrap_or(ptr::null_mut())
}

/// Evaluates a URL or bare domain and returns a newly allocated JSON C string.
///
/// Caller MUST release the returned pointer using `free_string`.
#[no_mangle]
pub extern "C" fn check_url(
    handle: *const EngineHandle,
    url: *const c_char,
    source_url: *const c_char,
    resource_type: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return serialize_result(&CheckResult::error_result("engine handle is null"));
        }

        let url_str = match c_str_to_optional_str(url) {
            Ok(Some(s)) => s,
            Ok(None) => return serialize_result(&CheckResult::error_result("url is null or empty")),
            Err(e) => return serialize_result(&CheckResult::error_result(e)),
        };

        let source_opt = match c_str_to_optional_str(source_url) {
            Ok(v) => v,
            Err(e) => return serialize_result(&CheckResult::error_result(e)),
        };

        let rtype_opt = match c_str_to_optional_str(resource_type) {
            Ok(v) => v,
            Err(e) => return serialize_result(&CheckResult::error_result(e)),
        };

        // SAFETY: `handle` is non-null and guaranteed valid for the duration of this call by CONTRACT.md.
        let handle_ref = unsafe { &*handle };
        let guard = match handle_ref.inner.read() {
            Ok(g) => g,
            Err(_) => return serialize_result(&CheckResult::error_result("engine lock poisoned")),
        };

        let result = guard.check_domain_or_url(url_str, source_opt, rtype_opt);
        serialize_result(&result)
    }))
    .unwrap_or_else(|_| serialize_result(&CheckResult::error_result("internal panic in check_url")))
}

/// Hot-reloads filter rules into an existing `EngineHandle` without blocking readers during I/O.
///
/// Returns `0` (`ERR_OK`) on success or a negative error code matching `CONTRACT.md`.
#[no_mangle]
pub extern "C" fn reload_rules(handle: *mut EngineHandle, rules_path: *const c_char) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return ERR_INVALID_HANDLE;
        }

        let path_opt = match c_str_to_optional_str(rules_path) {
            Ok(v) => v,
            Err(_) => return ERR_INVALID_UTF8,
        };

        // Compile new engine outside the write lock so concurrent readers remain unblocked.
        let new_engine = match path_opt {
            None => FilterEngine::from_defaults(),
            Some(path_str) => match FilterEngine::from_path(Path::new(path_str)) {
                Ok(eng) => eng,
                Err(_) => return ERR_IO_OR_PARSE,
            },
        };

        // SAFETY: `handle` is non-null and guaranteed valid for the duration of this call by CONTRACT.md.
        let handle_ref = unsafe { &*handle };
        let mut guard = match handle_ref.inner.write() {
            Ok(g) => g,
            Err(_) => return ERR_LOCK_POISONED,
        };
        *guard = new_engine;
        ERR_OK
    }))
    .unwrap_or(ERR_PANIC)
}

/// Compiles active domain/URL block rules into Chrome Manifest V3 `declarativeNetRequest` JSON
/// and writes them to `output_json_path`.
///
/// Compiles under a shared read lock and performs disk I/O off-lock so concurrent queries
/// experience zero contention. Returns `0` (`ERR_OK`) on success or a negative error code.
#[no_mangle]
pub extern "C" fn export_dnr_ruleset(
    handle: *const EngineHandle,
    output_json_path: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return ERR_INVALID_HANDLE;
        }

        let out_path = match c_str_to_optional_str(output_json_path) {
            Ok(Some(p)) => p,
            Ok(None) => return ERR_IO_OR_PARSE,
            Err(_) => return ERR_INVALID_UTF8,
        };

        // SAFETY: `handle` is non-null and guaranteed valid for the duration of this call.
        let handle_ref = unsafe { &*handle };
        let rules = {
            let guard = match handle_ref.inner.read() {
                Ok(g) => g,
                Err(_) => return ERR_LOCK_POISONED,
            };
            guard.compile_dnr_rules()
        };

        match engine::write_dnr_rules_file(&rules, Path::new(out_path)) {
            Ok(()) => ERR_OK,
            Err(_) => ERR_IO_OR_PARSE,
        }
    }))
    .unwrap_or(ERR_PANIC)
}

/// Reclaims and frees a C string allocated by `filter_engine.dll` via `CString::into_raw`.
///
/// Passing `NULL` is a safe no-op.
#[no_mangle]
pub extern "C" fn free_string(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() {
            // SAFETY: `ptr` was allocated by `CString::into_raw` in this library.
            unsafe {
                drop(CString::from_raw(ptr));
            }
        }
    }));
}

/// Destroys an `EngineHandle` allocated by `init_engine`.
///
/// Passing `NULL` is a safe no-op.
#[no_mangle]
pub extern "C" fn free_engine(handle: *mut EngineHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() {
            // SAFETY: `handle` was allocated by `Box::into_raw` in `init_engine`.
            unsafe {
                drop(Box::from_raw(handle));
            }
        }
    }));
}

fn c_str_to_optional_str<'a>(ptr: *const c_char) -> Result<Option<&'a str>, String> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: Caller passes a valid NUL-terminated C string per CONTRACT.md.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    match cstr.to_str() {
        Ok(s) if s.is_empty() => Ok(None),
        Ok(s) => Ok(Some(s)),
        Err(e) => Err(format!("invalid UTF-8 input string: {e}")),
    }
}

fn serialize_result(result: &CheckResult) -> *mut c_char {
    let json = serde_json::to_string(result).unwrap_or_else(|_| {
        r#"{"blocked":false,"rule":null,"category":"none","cosmetic_selectors":[],"error":"serialization failed"}"#.to_string()
    });
    match CString::new(json) {
        Ok(cstr) => cstr.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_path(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        std::env::temp_dir().join(format!("hybrid_adblocker_{nanos}_{name}"))
    }

    fn read_and_free_json(ptr: *mut c_char) -> CheckResult {
        assert!(!ptr.is_null(), "returned JSON pointer must not be null");
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .expect("valid UTF-8 JSON")
            .to_string();
        free_string(ptr);
        serde_json::from_str(&text).expect("valid CheckResult JSON")
    }

    #[test]
    fn test_init_engine_defaults_valid_empty_and_invalid_paths() {
        // 1. Default rules via NULL
        let h_default = init_engine(ptr::null());
        assert!(!h_default.is_null());
        free_engine(h_default);

        // 2. Default rules via empty string
        let empty_c = CString::new("").unwrap();
        let h_empty_str = init_engine(empty_c.as_ptr());
        assert!(!h_empty_str.is_null());
        free_engine(h_empty_str);

        // 3. Valid custom EasyList + hosts file
        let valid_path = unique_temp_path("valid_rules.txt");
        fs::write(
            &valid_path,
            "! test\n||customad.test^\n0.0.0.0 hostsad.test\n@@||ok.customad.test^\n",
        )
        .unwrap();
        let valid_c = CString::new(valid_path.to_str().unwrap()).unwrap();
        let h_valid = init_engine(valid_c.as_ptr());
        assert!(!h_valid.is_null());

        let url_c = CString::new("https://sub.customad.test/banner.js").unwrap();
        let res = read_and_free_json(check_url(h_valid, url_c.as_ptr(), ptr::null(), ptr::null()));
        assert!(res.blocked);
        assert_eq!(res.rule.as_deref(), Some("||customad.test^"));

        let hosts_c = CString::new("hostsad.test").unwrap();
        let dns_c = CString::new("dns").unwrap();
        let res_hosts = read_and_free_json(check_url(
            h_valid,
            hosts_c.as_ptr(),
            ptr::null(),
            dns_c.as_ptr(),
        ));
        assert!(res_hosts.blocked);
        assert_eq!(res_hosts.category, "hosts");
        assert!(res_hosts.cosmetic_selectors.is_empty());

        free_engine(h_valid);
        let _ = fs::remove_file(&valid_path);

        // 4. Empty rules file succeeds cleanly with 0 rules
        let empty_file = unique_temp_path("empty_rules.txt");
        fs::write(&empty_file, "").unwrap();
        let empty_file_c = CString::new(empty_file.to_str().unwrap()).unwrap();
        let h_empty_file = init_engine(empty_file_c.as_ptr());
        assert!(!h_empty_file.is_null());
        let check_c = CString::new("doubleclick.net").unwrap();
        let res_empty =
            read_and_free_json(check_url(h_empty_file, check_c.as_ptr(), ptr::null(), ptr::null()));
        assert!(!res_empty.blocked);
        free_engine(h_empty_file);
        let _ = fs::remove_file(&empty_file);

        // 5. Invalid nonexistent path returns NULL cleanly without panicking
        let missing_c = CString::new("Z:\\nonexistent\\hybrid_adblocker_missing_rules.txt").unwrap();
        let h_missing = init_engine(missing_c.as_ptr());
        assert!(h_missing.is_null());
    }

    #[test]
    fn test_check_domain_or_url_blocking_subdomains_exceptions_and_clean() {
        let eng = FilterEngine::from_defaults();
        assert!(eng.rule_count() > 20);

        // Blocked ad domain and nested subdomain
        let r1 = eng.check_domain_or_url(
            "https://stats.g.doubleclick.net/r/collect",
            Some("https://example.com/"),
            Some("script"),
        );
        assert!(r1.blocked);
        assert_eq!(r1.category, "ad");
        assert!(r1.cosmetic_selectors.contains(&".fake-download-btn".to_string()));

        // Exception / whitelist rule overrides parent domain block
        let r2 = eng.check_domain_or_url(
            "https://allowed.doubleclick.net/safe.js",
            Some("https://example.com/"),
            Some("script"),
        );
        assert!(!r2.blocked);
        assert_eq!(r2.category, "exception");
        assert_eq!(r2.rule.as_deref(), Some("@@||allowed.doubleclick.net^"));

        // Popunder rule
        let r3 = eng.check_domain_or_url(
            "https://cdn.popads.net/pop.js",
            Some("https://downloads.test/"),
            Some("popup"),
        );
        assert!(r3.blocked);
        assert_eq!(r3.category, "popunder");

        // Hosts rule with bare domain (DNS style)
        let r4 = eng.check_domain_or_url("ads.example.com", None, Some("dns"));
        assert!(r4.blocked);
        assert_eq!(r4.category, "hosts");
        assert!(r4.cosmetic_selectors.is_empty());

        // Clean domain allowed
        let r5 = eng.check_domain_or_url("https://rust-lang.org/learn", None, Some("main_frame"));
        assert!(!r5.blocked);
        assert_eq!(r5.category, "none");
        assert!(r5.rule.is_none());
    }

    #[test]
    fn test_reload_rules_concurrent_readers_stress() {
        let rules_v1 = unique_temp_path("rules_v1.txt");
        let rules_v2 = unique_temp_path("rules_v2.txt");
        fs::write(&rules_v1, "||phase1.adtest.com^\n").unwrap();
        fs::write(&rules_v2, "||phase2.adtest.com^\n").unwrap();

        let p1_c = CString::new(rules_v1.to_str().unwrap()).unwrap();
        let handle = init_engine(p1_c.as_ptr());
        assert!(!handle.is_null());

        let stop = Arc::new(AtomicBool::new(false));
        let handle_addr = handle as usize;

        let mut readers = Vec::new();
        for _ in 0..8 {
            let stop_flag = Arc::clone(&stop);
            readers.push(thread::spawn(move || {
                let h = handle_addr as *const EngineHandle;
                let u1 = CString::new("phase1.adtest.com").unwrap();
                let u2 = CString::new("phase2.adtest.com").unwrap();
                let mut iterations = 0usize;
                while !stop_flag.load(Ordering::Relaxed) || iterations < 50 {
                    let r1 = read_and_free_json(check_url(h, u1.as_ptr(), ptr::null(), ptr::null()));
                    let r2 = read_and_free_json(check_url(h, u2.as_ptr(), ptr::null(), ptr::null()));
                    assert!(r1.error.is_none());
                    assert!(r2.error.is_none());
                    iterations += 1;
                }
            }));
        }

        // Perform multiple hot reloads while readers are active
        let p2_c = CString::new(rules_v2.to_str().unwrap()).unwrap();
        let bad_c = CString::new("Z:\\does_not_exist\\bad_rules.txt").unwrap();

        assert_eq!(reload_rules(handle, p2_c.as_ptr()), ERR_OK);
        assert_eq!(reload_rules(handle, bad_c.as_ptr()), ERR_IO_OR_PARSE);
        assert_eq!(reload_rules(handle, p1_c.as_ptr()), ERR_OK);
        assert_eq!(reload_rules(handle, p2_c.as_ptr()), ERR_OK);

        stop.store(true, Ordering::Relaxed);
        for t in readers {
            t.join().expect("reader thread panicked");
        }

        // Verify final state reflects rules_v2 and invalid reload did not corrupt rules
        let u2 = CString::new("phase2.adtest.com").unwrap();
        let u1 = CString::new("phase1.adtest.com").unwrap();
        let r2 = read_and_free_json(check_url(handle, u2.as_ptr(), ptr::null(), ptr::null()));
        let r1 = read_and_free_json(check_url(handle, u1.as_ptr(), ptr::null(), ptr::null()));
        assert!(r2.blocked);
        assert!(!r1.blocked);

        free_engine(handle);
        let _ = fs::remove_file(&rules_v1);
        let _ = fs::remove_file(&rules_v2);
    }

    #[test]
    fn test_ffi_memory_lifecycle_and_null_safety() {
        // Null frees must be safe no-ops
        free_string(ptr::null_mut());
        free_engine(ptr::null_mut());

        // Null handle returns ERR_INVALID_HANDLE on reload and structured JSON error on check_url
        assert_eq!(reload_rules(ptr::null_mut(), ptr::null()), ERR_INVALID_HANDLE);

        let url_c = CString::new("https://doubleclick.net").unwrap();
        let err_res = read_and_free_json(check_url(
            ptr::null(),
            url_c.as_ptr(),
            ptr::null(),
            ptr::null(),
        ));
        assert!(!err_res.blocked);
        assert!(err_res.error.is_some());

        // Full FFI round-trip allocation + free
        let handle = init_engine(ptr::null());
        assert!(!handle.is_null());

        let err_null_url =
            read_and_free_json(check_url(handle, ptr::null(), ptr::null(), ptr::null()));
        assert!(!err_null_url.blocked);
        assert!(err_null_url.error.is_some());

        let ok_res = read_and_free_json(check_url(
            handle,
            url_c.as_ptr(),
            ptr::null(),
            ptr::null(),
        ));
        assert!(ok_res.blocked);
        assert!(ok_res.error.is_none());

        free_engine(handle);
    }

    #[test]
    fn test_protected_domains_never_blocked() {
        let rules_dir = unique_temp_path("protected_domains_dir");
        fs::create_dir_all(&rules_dir).unwrap();
        let learned_path = rules_dir.join("learned_rules.txt");
        fs::write(
            &learned_path,
            concat!(
                "||googlevideo.com^\n",
                "||rr1---sn-abc.googlevideo.com^\n",
                "||youtube.com^\n",
                "||www.youtube.com^\n",
                "||ytimg.com^\n",
                "||i.ytimg.com^\n",
                "||googleapis.com^\n",
                "||youtubei.googleapis.com^\n",
                "0.0.0.0 googlevideo.com\n",
                "0.0.0.0 youtube.com\n",
                "||evil-tracker.test^\n"
            ),
        )
        .unwrap();

        let dir_c = CString::new(rules_dir.to_str().unwrap()).unwrap();
        let handle = init_engine(dir_c.as_ptr());
        assert!(!handle.is_null());

        let protected_urls = [
            "https://googlevideo.com",
            "https://rr1---sn-abc.googlevideo.com/videoplayback",
            "https://youtube.com",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            "https://ytimg.com",
            "https://i.ytimg.com/vi/abc/hqdefault.jpg",
            "https://googleapis.com",
            "https://youtubei.googleapis.com/youtubei/v1/player",
        ];

        for u in &protected_urls {
            let url_c = CString::new(*u).unwrap();
            let res = read_and_free_json(check_url(handle, url_c.as_ptr(), ptr::null(), ptr::null()));
            assert!(
                !res.blocked,
                "protected URL {u} must NEVER be blocked even if present in learned_rules.txt, got: {res:?}"
            );
            assert!(res.error.is_none());
        }

        // Non-protected learned tracker must still be blocked
        let evil_c = CString::new("https://evil-tracker.test/pixel.js").unwrap();
        let evil_res = read_and_free_json(check_url(handle, evil_c.as_ptr(), ptr::null(), ptr::null()));
        assert!(evil_res.blocked, "non-protected learned rule should be blocked");

        // Confirm protected domains are also absent from compiled DNR rules
        let dnr_out = rules_dir.join("dnr.json");
        let dnr_out_c = CString::new(dnr_out.to_str().unwrap()).unwrap();
        assert_eq!(export_dnr_ruleset(handle, dnr_out_c.as_ptr()), ERR_OK);
        let dnr_raw = fs::read_to_string(&dnr_out).unwrap();
        let dnr_rules: Vec<engine::DnrRule> = serde_json::from_str(&dnr_raw).unwrap();
        for rule in &dnr_rules {
            let f = rule.condition.url_filter.to_ascii_lowercase();
            assert!(!f.contains("googlevideo.com"), "DNR must never block googlevideo.com: {f}");
            assert!(!f.contains("youtube.com"), "DNR must never block youtube.com: {f}");
            assert!(!f.contains("ytimg.com"), "DNR must never block ytimg.com: {f}");
            assert!(!f.contains("googleapis.com"), "DNR must never block googleapis.com: {f}");
        }

        free_engine(handle);
        let _ = fs::remove_dir_all(&rules_dir);
    }

    #[test]
    fn test_reload_rules_hot_swap() {
        let rules_dir = unique_temp_path("hot_swap_dir");
        fs::create_dir_all(&rules_dir).unwrap();
        let base_path = rules_dir.join("blocklist.txt");
        let learned_path = rules_dir.join("learned_rules.txt");
        fs::write(&base_path, "||initial-ad.test^\n").unwrap();
        fs::write(&learned_path, "! learned rules\n").unwrap();

        let dir_c = CString::new(rules_dir.to_str().unwrap()).unwrap();
        let handle = init_engine(dir_c.as_ptr());
        assert!(!handle.is_null());

        let new_domain_c = CString::new("https://freshly-learned-ad.test/beacon").unwrap();
        let before = read_and_free_json(check_url(
            handle,
            new_domain_c.as_ptr(),
            ptr::null(),
            ptr::null(),
        ));
        assert!(!before.blocked, "new domain must initially be allowed");

        // Spawn concurrent reader threads querying continuously during reload
        let stop = Arc::new(AtomicBool::new(false));
        let handle_addr = handle as usize;
        let mut readers = Vec::new();
        for _ in 0..8 {
            let stop_flag = Arc::clone(&stop);
            readers.push(thread::spawn(move || {
                let h = handle_addr as *const EngineHandle;
                let init_u = CString::new("https://initial-ad.test/ad.js").unwrap();
                let learned_u = CString::new("https://freshly-learned-ad.test/beacon").unwrap();
                let mut count = 0usize;
                while !stop_flag.load(Ordering::Relaxed) || count < 40 {
                    let r1 = read_and_free_json(check_url(h, init_u.as_ptr(), ptr::null(), ptr::null()));
                    let r2 = read_and_free_json(check_url(h, learned_u.as_ptr(), ptr::null(), ptr::null()));
                    assert!(r1.blocked);
                    assert!(r1.error.is_none());
                    assert!(r2.error.is_none());
                    count += 1;
                }
            }));
        }

        // Append newly discovered domain to learned_rules.txt and hot-reload
        fs::write(&learned_path, "! learned rules\n||freshly-learned-ad.test^\n").unwrap();
        assert_eq!(reload_rules(handle, dir_c.as_ptr()), ERR_OK);

        // Immediately verify newly learned domain is now blocked
        let after = read_and_free_json(check_url(
            handle,
            new_domain_c.as_ptr(),
            ptr::null(),
            ptr::null(),
        ));
        assert!(after.blocked, "newly learned domain must be blocked immediately after reload_rules");
        assert_eq!(after.rule.as_deref(), Some("||freshly-learned-ad.test^"));

        stop.store(true, Ordering::Relaxed);
        for t in readers {
            t.join().expect("concurrent reader thread must not panic or deadlock");
        }

        free_engine(handle);
        let _ = fs::remove_dir_all(&rules_dir);
    }

    #[test]
    fn test_export_dnr_ruleset_valid_json() {
        let rules_dir = unique_temp_path("dnr_export_dir");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(
            rules_dir.join("blocklist.txt"),
            concat!(
                "||doubleclick.net^\n",
                "||googlesyndication.com^\n",
                "||popads.net^$third-party\n",
                "/pagead/js/adsbygoogle.js\n",
                "##.ad-banner\n",
                "##.ytp-ad-player-overlay\n",
                "##.ytp-ad-module\n",
                "youtube.com##.ytp-ad-player-overlay\n",
            ),
        )
        .unwrap();
        fs::write(
            rules_dir.join("learned_rules.txt"),
            "||telemetry.learned-ad.test^\n||googlevideo.com^\n",
        )
        .unwrap();
        fs::write(
            rules_dir.join("whitelist.txt"),
            "@@||allowed.doubleclick.net^\n#@#.ytp-ad-player-overlay\n",
        )
        .unwrap();

        let dir_c = CString::new(rules_dir.to_str().unwrap()).unwrap();
        let handle = init_engine(dir_c.as_ptr());
        assert!(!handle.is_null());

        // Null-safety checks on export_dnr_ruleset
        let out_path = rules_dir.join("dnr_ruleset.json");
        let out_c = CString::new(out_path.to_str().unwrap()).unwrap();
        assert_eq!(export_dnr_ruleset(ptr::null(), out_c.as_ptr()), ERR_INVALID_HANDLE);
        assert_eq!(export_dnr_ruleset(handle, ptr::null()), ERR_IO_OR_PARSE);

        // Export valid MV3 DNR JSON
        assert_eq!(export_dnr_ruleset(handle, out_c.as_ptr()), ERR_OK);
        let raw_json = fs::read_to_string(&out_path).expect("exported DNR JSON should exist");
        let rules: Vec<engine::DnrRule> =
            serde_json::from_str(&raw_json).expect("exported DNR output must be valid JSON");

        assert!(!rules.is_empty(), "exported DNR rules must not be empty");
        assert!(
            rules.len() <= engine::MAX_DNR_DYNAMIC_RULES,
            "exported DNR rules must stay within MV3 dynamic rule limits"
        );

        let mut seen_ids = std::collections::HashSet::new();
        let mut has_learned = false;
        let mut has_doubleclick = false;
        for rule in &rules {
            assert!(rule.id >= 1, "MV3 DNR rule id must be >= 1");
            assert!(seen_ids.insert(rule.id), "MV3 DNR rule ids must be unique");
            assert_eq!(rule.action.action_type, "block");
            assert!(
                !rule.condition.url_filter.trim().is_empty(),
                "MV3 DNR urlFilter must not be empty"
            );
            assert!(
                !rule.condition.resource_types.is_empty(),
                "MV3 DNR resourceTypes must not be empty"
            );
            if rule.condition.url_filter == "||telemetry.learned-ad.test^" {
                has_learned = true;
            }
            if rule.condition.url_filter == "||doubleclick.net^" {
                has_doubleclick = true;
                assert_eq!(
                    rule.condition.excluded_request_domains.as_deref(),
                    Some(&["allowed.doubleclick.net".to_string()][..]),
                    "subdomain exception must be preserved in DNR condition"
                );
            }
            assert!(
                !rule.condition.url_filter.contains("googlevideo.com"),
                "protected domain must never be exported to DNR"
            );
        }
        assert!(has_learned, "learned_rules.txt domain must be present in exported DNR JSON");
        assert!(has_doubleclick, "doubleclick.net must be present in exported DNR JSON");

        // Confirm .ytp-ad-player-overlay and .ytp-ad-module are excluded from cosmetic selectors
        let yt_c = CString::new("https://www.youtube.com/watch?v=test").unwrap();
        let yt_res = read_and_free_json(check_url(handle, yt_c.as_ptr(), yt_c.as_ptr(), ptr::null()));
        assert!(!yt_res.blocked);
        assert!(
            !yt_res
                .cosmetic_selectors
                .iter()
                .any(|s| s.contains(".ytp-ad-player-overlay") || s.contains(".ytp-ad-module")),
            "YouTube ad player overlay selectors must be excluded from cosmetic rules, got: {:?}",
            yt_res.cosmetic_selectors
        );
        assert!(
            yt_res.cosmetic_selectors.contains(&".ad-banner".to_string()),
            "general cosmetic rules must remain intact"
        );

        free_engine(handle);
        let _ = fs::remove_dir_all(&rules_dir);
    }
}
