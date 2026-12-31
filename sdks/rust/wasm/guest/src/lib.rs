//! Fixed-slot verifier binding with no ambient imports in its release configuration.
#![deny(unsafe_op_in_unsafe_fn)]
#[allow(dead_code)]
mod abi;
#[allow(dead_code)]
mod archive;
use abi::{Route, REQUEST_SLOT, RESPONSE_SLOT};
use std::ptr::{addr_of, addr_of_mut};

static mut ARCHIVE: [u8; archive::ARCHIVE_SLOT] = [0; archive::ARCHIVE_SLOT];
static mut REQUEST: [u8; REQUEST_SLOT] = [0; REQUEST_SLOT];
static mut RESPONSE: [u8; RESPONSE_SLOT] = [0; RESPONSE_SLOT];
static mut RESPONSE_LEN: u32 = 0;
static mut ACTIVE: bool = false;

#[cfg(feature = "inventory-negative-control")]
#[link(wasm_import_module = "env")]
unsafe extern "C" {
    fn bap_inventory_control();
}

#[unsafe(no_mangle)]
pub extern "C" fn bap_request_ptr() -> u32 {
    addr_of!(REQUEST).cast::<u8>() as usize as u32
}
#[unsafe(no_mangle)]
pub extern "C" fn bap_response_ptr() -> u32 {
    addr_of!(RESPONSE).cast::<u8>() as usize as u32
}
#[unsafe(no_mangle)]
pub extern "C" fn bap_response_len() -> u32 {
    // SAFETY: the module has unshared memory and the host permits one in-flight call per instance.
    unsafe { RESPONSE_LEN }
}
fn call(route: Route, len: u32) -> u32 {
    // SAFETY: only fixed, statically allocated buffers are addressed. No caller supplies a pointer.
    // The length gate precedes slicing, parsing, or any allocation driven by the supplied length.
    unsafe {
        RESPONSE_LEN = 0;
        std::ptr::write_bytes(addr_of_mut!(RESPONSE).cast::<u8>(), 0, RESPONSE_SLOT);
        if ACTIVE || len == 0 || len as usize > REQUEST_SLOT {
            return 0;
        }
        ACTIVE = true;
        let request = std::slice::from_raw_parts(addr_of!(REQUEST).cast::<u8>(), len as usize);
        let result = abi::preflight(route, request).and_then(|parsed| {
            let output =
                std::slice::from_raw_parts_mut(addr_of_mut!(RESPONSE).cast::<u8>(), RESPONSE_SLOT);
            abi::verify(&parsed, output)
        });
        ACTIVE = false;
        match result {
            Ok(n) => {
                RESPONSE_LEN = n as u32;
                1
            }
            Err(_) => {
                std::ptr::write_bytes(addr_of_mut!(RESPONSE).cast::<u8>(), 0, RESPONSE_SLOT);
                0
            }
        }
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn bap_verify_grant(major: u32, len: u32) -> u32 {
    #[cfg(feature = "inventory-negative-control")]
    // SAFETY: this deliberately imported function exists only in the compiled inventory negative control.
    unsafe {
        bap_inventory_control();
    }
    call(Route::Grant(major), len)
}
#[unsafe(no_mangle)]
pub extern "C" fn bap_check_http_envelope(major: u32, len: u32) -> u32 {
    call(Route::Http(major), len)
}
#[unsafe(no_mangle)]
pub extern "C" fn bap_check_loopback_envelope(len: u32) -> u32 {
    call(Route::Loopback, len)
}
#[unsafe(no_mangle)]
pub extern "C" fn bap_check_artifact_envelope(len: u32) -> u32 {
    call(Route::Artifact, len)
}

#[cfg(feature = "allocation-instrumentation")]
mod allocation {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicU32, Ordering};
    pub struct Counting;
    static CALLS: AtomicU32 = AtomicU32::new(0);
    // SAFETY: every allocator operation delegates unchanged to the actual System allocator.
    // The counter observes calls; it never substitutes memory or verifier behavior.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            CALLS.fetch_add(1, Ordering::Relaxed);
            unsafe { System.alloc(layout) }
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            CALLS.fetch_add(1, Ordering::Relaxed);
            unsafe { System.alloc_zeroed(layout) }
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            CALLS.fetch_add(1, Ordering::Relaxed);
            unsafe { System.realloc(ptr, layout, new_size) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) }
        }
    }
    #[global_allocator]
    static GLOBAL: Counting = Counting;
    #[unsafe(no_mangle)]
    pub extern "C" fn bap_allocation_calls() -> u32 {
        CALLS.load(Ordering::Relaxed)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn bap_reset_allocation_calls() {
        CALLS.store(0, Ordering::Relaxed);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bap_archive_ptr() -> u32 {
    addr_of!(ARCHIVE).cast::<u8>() as usize as u32
}
#[unsafe(no_mangle)]
pub extern "C" fn bap_verify_offline_anchored_export(archive_len: u32, request_len: u32) -> u32 {
    // SAFETY: fixed unshared slots; both lengths refuse before slicing, parsing or allocation.
    unsafe {
        RESPONSE_LEN = 0;
        std::ptr::write_bytes(addr_of_mut!(RESPONSE).cast::<u8>(), 0, RESPONSE_SLOT);
        if ACTIVE
            || archive_len == 0
            || archive_len as usize > archive::ARCHIVE_SLOT
            || request_len == 0
            || request_len as usize > REQUEST_SLOT
        {
            return 0;
        }
        ACTIVE = true;
        let request =
            std::slice::from_raw_parts(addr_of!(REQUEST).cast::<u8>(), request_len as usize);
        let bytes =
            std::slice::from_raw_parts(addr_of!(ARCHIVE).cast::<u8>(), archive_len as usize);
        let output =
            std::slice::from_raw_parts_mut(addr_of_mut!(RESPONSE).cast::<u8>(), RESPONSE_SLOT);
        let result =
            archive::preflight(request).and_then(|parsed| archive::verify(&parsed, bytes, output));
        ACTIVE = false;
        match result {
            Ok(n) => {
                RESPONSE_LEN = n as u32;
                1
            }
            Err(_) => {
                std::ptr::write_bytes(addr_of_mut!(RESPONSE).cast::<u8>(), 0, RESPONSE_SLOT);
                0
            }
        }
    }
}
