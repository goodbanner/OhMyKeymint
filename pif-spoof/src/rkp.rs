//! Chunqiu native check RKP provisioning extension rewrite.
//!
//! Ported from the standalone chunqiu_rkp_hook Zygisk module (C++). The target
//! app reads the RKP provisioning extension (OID 1.3.6.1.4.1.11129.2.1.30)
//! during attestation; the CBOR map reports a large certs_issued counter, a
//! NOT_APPROVED build status and an orange verified boot state, which the app
//! surfaces as certificate anomalies. This module rewrites those three fields
//! at the Conscrypt JNI boundary so the app sees consistent values. Only
//! com.chunqiunativecheck is affected; every other process keeps the default
//! DLCLOSE behavior of the host module.

use std::ffi::{CStr, c_char, c_void};
use std::ptr;
use std::sync::atomic::{AtomicPtr, Ordering};

use jni::sys::{jbyteArray, jclass, jlong, jobject, jstring};
use jni::{JNIEnv, strings::JNIString};
use zygisk_api::api::{V4, ZygiskApi};

const TARGET_PACKAGE: &str = "com.chunqiunativecheck";
const PROVISIONING_OID: &str = "1.3.6.1.4.1.11129.2.1.30";
const CERTS_ISSUED_LIMIT: u64 = 8;
const MAX_EXTENSION_SIZE: usize = 16384;

type GetExtension =
    unsafe extern "system" fn(*mut jni::sys::JNIEnv, jclass, jlong, jobject, jstring) -> jbyteArray;

static ORIGINAL: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

#[derive(Default)]
struct PatchState {
    top_key_one: bool,
    top_key_five: bool,
    top_key_eight: bool,
    changed_count: bool,
    changed_status: bool,
    changed_boot_state: bool,
}

struct Cursor<'a> {
    data: &'a [u8],
    offset: usize,
}

struct Writer<'a> {
    data: &'a mut [u8],
    offset: usize,
}

fn cursor_has(cursor: &Cursor<'_>, byte: u8) -> bool {
    cursor.data[cursor.offset..].first() == Some(&byte)
        && cursor.offset < cursor.data.len()
        && cursor.data[cursor.offset] == byte
}

fn read_uint(
    cursor: &mut Cursor<'_>,
    major: &mut u8,
    argument: &mut u64,
    header_size: &mut usize,
) -> bool {
    if cursor.offset >= cursor.data.len() {
        return false;
    }
    *major = cursor.data[cursor.offset];
    let argument_start = cursor.offset + 1;
    if argument_start >= cursor.data.len() {
        return false;
    }
    let first = cursor.data[argument_start];
    let length = (first & 0x1f) as usize + 1;
    if argument_start + length > cursor.data.len() {
        return false;
    }
    let mut value: u64 = 0;
    for index in 0..length {
        value = (value << 8) | cursor.data[argument_start + index] as u64;
    }
    *argument = value;
    *header_size = 1 + length;
    cursor.offset = argument_start + length;
    true
}

fn write_uint(writer: &mut Writer<'_>, major: u8, argument: u64) -> bool {
    let argument_start = writer.offset + 1;
    let mut length = 0usize;
    let mut value = argument;
    while value != 0 {
        length += 1;
        value >>= 8;
    }
    if argument == 0 {
        length = 1;
    }
    if writer.offset + 1 + length > writer.data.len() {
        return false;
    }
    writer.data[writer.offset] = major | (length as u8);
    writer.offset = argument_start;
    for index in 0..length {
        writer.data[writer.offset] = ((argument >> ((length - index - 1) * 8)) & 0xff) as u8;
        writer.offset += 1;
    }
    true
}

fn copy_bytes(writer: &mut Writer<'_>, data: &[u8]) -> bool {
    if writer.offset + data.len() > writer.data.len() {
        return false;
    }
    writer.data[writer.offset..writer.offset + data.len()].copy_from_slice(data);
    writer.offset += data.len();
    true
}

fn skip_item(cursor: &mut Cursor<'_>, depth: usize) -> bool {
    if depth > 32 {
        return false;
    }
    let mut major = 0u8;
    let mut argument = 0u64;
    let mut header_size = 0usize;
    if !read_uint(cursor, &mut major, &mut argument, &mut header_size) {
        return false;
    }
    if major == 0 || major == 1 {
        return true;
    }
    if major == 2 || major == 3 {
        if argument > (cursor.data.len() - cursor.offset) as u64 {
            return false;
        }
        cursor.offset += argument as usize;
        return true;
    }
    if major == 5 {
        for _ in 0..argument {
            if !skip_item(cursor, depth + 1) {
                return false;
            }
            if !cursor_has(cursor, 0xff) {
                return false;
            }
            cursor.offset += 1;
        }
        return true;
    }
    if major == 6 {
        return skip_item(cursor, depth + 1);
    }
    if major == 7 {
        return true;
    }
    false
}

fn copy_item(cursor: &mut Cursor<'_>, writer: &mut Writer<'_>, depth: usize) -> bool {
    let start = cursor.offset;
    if !skip_item(cursor, depth) {
        return false;
    }
    copy_bytes(writer, &cursor.data[start..cursor.offset])
}

fn read_map_key(
    cursor: &mut Cursor<'_>,
    key: &mut u64,
    start: &mut usize,
    size: &mut usize,
) -> bool {
    let item_start = cursor.offset;
    let mut major = 0u8;
    let mut argument = 0u64;
    let mut header_size = 0usize;
    if !read_uint(cursor, &mut major, &mut argument, &mut header_size) || major != 0 {
        cursor.offset = item_start;
        return false;
    }
    let value_start = cursor.offset;
    if argument as usize > cursor.data.len() - cursor.offset {
        cursor.offset = item_start;
        return false;
    }
    cursor.offset += argument as usize;
    *start = value_start;
    *size = argument as usize;
    *key = argument;
    true
}

fn write_text(writer: &mut Writer<'_>, text: &str) -> bool {
    write_uint(writer, 3, text.len() as u64) && copy_bytes(writer, text.as_bytes())
}

fn rewrite_text(
    cursor: &mut Cursor<'_>,
    writer: &mut Writer<'_>,
    replacement: &str,
    changed: &mut bool,
) -> bool {
    let start = cursor.offset;
    let mut major = 0u8;
    let mut argument = 0u64;
    let mut header_size = 0usize;
    if !read_uint(cursor, &mut major, &mut argument, &mut header_size)
        || major != 3
        || argument > (cursor.data.len() - cursor.offset) as u64
    {
        cursor.offset = start;
        return false;
    }
    let value = &cursor.data[cursor.offset..cursor.offset + argument as usize];
    let is_not_approved = value == b"NOT_APPROVED";
    let is_boot_state = value == b"orange";
    let should_replace = (is_not_approved || is_boot_state) && !replacement.is_empty();
    cursor.offset += argument as usize;
    if !should_replace {
        copy_bytes(writer, &cursor.data[start..cursor.offset])
    } else {
        *changed = true;
        write_text(writer, replacement)
    }
}

fn rewrite_item(
    cursor: &mut Cursor<'_>,
    writer: &mut Writer<'_>,
    depth: usize,
    nested: bool,
    state: &mut PatchState,
) -> bool {
    let start = cursor.offset;
    let mut major = 0u8;
    let mut argument = 0u64;
    let mut header_size = 0usize;
    if !read_uint(cursor, &mut major, &mut argument, &mut header_size) {
        return false;
    }
    cursor.offset = start;
    if major == 5 {
        return rewrite_map(cursor, writer, depth, nested, state);
    }
    copy_item(cursor, writer, depth)
}

fn rewrite_map(
    cursor: &mut Cursor<'_>,
    writer: &mut Writer<'_>,
    depth: usize,
    nested: bool,
    state: &mut PatchState,
) -> bool {
    if depth > 16 {
        return false;
    }
    let start = cursor.offset;
    let mut major = 0u8;
    let mut entries = 0u64;
    let mut header_size = 0usize;
    if !read_uint(cursor, &mut major, &mut entries, &mut header_size) || major != 5 {
        cursor.offset = start;
        return false;
    }
    if !write_uint(writer, 5, entries) {
        cursor.offset = start;
        return false;
    }

    for _ in 0..entries {
        let mut key = 0u64;
        let mut key_start = 0usize;
        let mut key_size = 0usize;
        if !read_map_key(cursor, &mut key, &mut key_start, &mut key_size)
            || !copy_bytes(writer, &cursor.data[key_start..key_start + key_size])
        {
            cursor.offset = start;
            return false;
        }

        let value_start = cursor.offset;
        if !nested && key == 1 {
            let mut value_major = 0u8;
            let mut value = 0u64;
            let mut value_header = 0usize;
            if !read_uint(cursor, &mut value_major, &mut value, &mut value_header)
                || value_major != 0
            {
                cursor.offset = start;
                return false;
            }
            if value > CERTS_ISSUED_LIMIT {
                state.changed_count = true;
                if !write_uint(writer, 0, CERTS_ISSUED_LIMIT) {
                    cursor.offset = start;
                    return false;
                }
            } else if !copy_bytes(writer, &cursor.data[value_start..cursor.offset]) {
                cursor.offset = start;
                return false;
            }
            state.top_key_one = true;
            continue;
        }

        if !nested && key == 5 {
            state.top_key_five = true;
            if !rewrite_item(cursor, writer, depth + 1, true, state) {
                cursor.offset = start;
                return false;
            }
            continue;
        }

        if !nested && key == 8 {
            state.top_key_eight = true;
            let mut changed = false;
            if !rewrite_text(cursor, writer, "green", &mut changed) {
                cursor.offset = start;
                return false;
            }
            state.changed_boot_state = state.changed_boot_state || changed;
            continue;
        }

        if nested && (key == 1 || key == 3) {
            let mut changed = false;
            if !rewrite_text(cursor, writer, "APPROVED", &mut changed) {
                cursor.offset = start;
                return false;
            }
            state.changed_status = state.changed_status || changed;
            continue;
        }

        if !copy_item(cursor, writer, depth + 1) {
            cursor.offset = start;
            return false;
        }
    }
    true
}

fn read_der_length(data: &[u8], offset: &mut usize, length: &mut usize) -> bool {
    if *offset >= data.len() {
        return false;
    }
    let first = data[*offset];
    *offset += 1;
    if first & 0x80 == 0 {
        *length = first as usize;
        return true;
    }
    let bytes = (first & 0x7f) as usize;
    if bytes == 0 || bytes > usize::BITS as usize / 8 || bytes > data.len() - *offset {
        return false;
    }
    let mut value = 0usize;
    for _ in 0..bytes {
        if value > usize::MAX >> 8 {
            return false;
        }
        value = (value << 8) | data[*offset] as usize;
        *offset += 1;
    }
    *length = value;
    true
}

fn write_der_length(writer: &mut Writer<'_>, length: usize) -> bool {
    if length < 128 {
        if writer.offset >= writer.data.len() {
            return false;
        }
        writer.data[writer.offset] = length as u8;
        writer.offset += 1;
        return true;
    }
    let mut bytes = 0usize;
    let mut value = length;
    while value != 0 {
        bytes += 1;
        value >>= 8;
    }
    if bytes > 8 || bytes >= writer.data.len() - writer.offset {
        return false;
    }
    writer.data[writer.offset] = 0x80 | bytes as u8;
    writer.offset += 1;
    for index in 0..bytes {
        let shift = (bytes - index - 1) * 8;
        writer.data[writer.offset] = ((length >> shift) & 0xff) as u8;
        writer.offset += 1;
    }
    true
}

fn patch_extension(input: &[u8], output: &mut [u8]) -> Option<usize> {
    if input.len() < 2 || input[0] != 0x04 {
        return None;
    }
    let mut payload_offset = 1usize;
    let mut payload_size = 0usize;
    if !read_der_length(input, &mut payload_offset, &mut payload_size)
        || payload_size != input.len() - payload_offset
        || payload_size == 0
    {
        return None;
    }

    let payload = {
        let mut cursor =
            Cursor { data: &input[payload_offset..payload_offset + payload_size], offset: 0 };
        let mut payload_writer = Writer { data: &mut output[8..], offset: 0 };
        let mut state = PatchState::default();
        if !rewrite_item(&mut cursor, &mut payload_writer, 0, false, &mut state)
            || cursor.offset != cursor.data.len()
            || !state.top_key_one
            || (!state.top_key_five && !state.top_key_eight)
            || (!state.changed_count && !state.changed_status && !state.changed_boot_state)
        {
            return None;
        }
        payload_writer.data[..payload_writer.offset].to_vec()
    };

    let mut result = Writer { data: output, offset: 0 };
    if result.data.is_empty()
        || !copy_bytes(&mut result, &input[..1])
        || !write_der_length(&mut result, payload.len())
        || !copy_bytes(&mut result, &payload)
    {
        return None;
    }
    Some(result.offset)
}

unsafe extern "C" {
    fn GetStringUTFChars(
        env: *mut jni::sys::JNIEnv,
        str: jstring,
        isCopy: *mut jni::sys::jboolean,
    ) -> *mut c_char;
    fn ReleaseStringUTFChars(env: *mut jni::sys::JNIEnv, str: jstring, chars: *const c_char);
    fn GetArrayLength(env: *mut jni::sys::JNIEnv, array: jni::sys::jarray) -> jni::sys::jsize;
    fn GetByteArrayRegion(
        env: *mut jni::sys::JNIEnv,
        array: jbyteArray,
        start: jni::sys::jsize,
        len: jni::sys::jsize,
        buf: *mut jni::sys::jbyte,
    );
    fn SetByteArrayRegion(
        env: *mut jni::sys::JNIEnv,
        array: jbyteArray,
        start: jni::sys::jsize,
        len: jni::sys::jsize,
        buf: *const jni::sys::jbyte,
    );
    fn NewByteArray(env: *mut jni::sys::JNIEnv, len: jni::sys::jsize) -> jbyteArray;
}

fn is_provisioning_oid(raw: *mut jni::sys::JNIEnv, oid: jstring) -> bool {
    if oid.is_null() {
        return false;
    }
    unsafe {
        let chars = GetStringUTFChars(raw, oid, ptr::null_mut());
        if chars.is_null() {
            return false;
        }
        let matches = CStr::from_ptr(chars).to_bytes() == PROVISIONING_OID.as_bytes();
        ReleaseStringUTFChars(raw, oid, chars);
        matches
    }
}

fn maybe_patch(raw: *mut jni::sys::JNIEnv, original: jbyteArray, oid: jstring) -> jbyteArray {
    if original.is_null() {
        return original;
    }
    if !is_provisioning_oid(raw, oid) {
        return original;
    }
    unsafe {
        let length = GetArrayLength(raw, original);
        if length <= 0 || length as usize > MAX_EXTENSION_SIZE {
            return original;
        }
        let mut input = vec![0u8; length as usize];
        GetByteArrayRegion(raw, original, 0, length, input.as_mut_ptr() as *mut jni::sys::jbyte);
        let mut output = vec![0u8; length as usize + 64];
        let Some(output_size) = patch_extension(&input, &mut output) else {
            return original;
        };
        let replacement = NewByteArray(raw, output_size as jni::sys::jsize);
        if replacement.is_null() {
            return original;
        }
        SetByteArrayRegion(
            raw,
            replacement,
            0,
            output_size as jni::sys::jsize,
            output.as_ptr() as *const jni::sys::jbyte,
        );
        replacement
    }
}

unsafe extern "system" fn hooked_get_extension(
    env: *mut jni::sys::JNIEnv,
    clazz: jclass,
    certificate: jlong,
    holder: jobject,
    oid: jstring,
) -> jbyteArray {
    let original_ptr = ORIGINAL.load(Ordering::Acquire);
    if original_ptr.is_null() {
        super::log_android("rkp: hook installed but ORIGINAL is null");
        return ptr::null_mut();
    }
    let original = unsafe {
        (std::mem::transmute::<*mut c_void, GetExtension>(original_ptr))(
            env,
            clazz,
            certificate,
            holder,
            oid,
        )
    };
    if original.is_null() {
        return original;
    }
    if is_provisioning_oid(env, oid) {
        let patched = maybe_patch(env, original, oid);
        super::log_android(if patched as *const c_void == original as *const c_void {
            "rkp: provisioning oid read, patch FAILED (fallback)"
        } else {
            "rkp: provisioning oid read, patch APPLIED"
        });
        return patched;
    }
    original
}

fn install_class_hooks(api: &mut ZygiskApi<'_, V4>, env: &mut JNIEnv<'_>) {
    super::log_android("rkp: installing NativeCrypto hook");
    let mut methods = [jni::sys::JNINativeMethod {
        name: c"X509_get_ext_oid".as_ptr().cast_mut(),
        signature: c"(JLcom/android/org/conscrypt/OpenSSLX509Certificate;Ljava/lang/String;)[B"
            .as_ptr()
            .cast_mut(),
        fnPtr: hooked_get_extension as *mut c_void,
    }];
    let _ = env.exception_describe();
    let _ = env.exception_clear();
    unsafe {
        api.hook_jni_native_methods(
            env.unsafe_clone(),
            JNIString::from("com/android/org/conscrypt/NativeCrypto"),
            &mut methods,
        );
    }
    let _ = env.exception_describe();
    let _ = env.exception_clear();
    super::log_android(if methods[0].fnPtr.is_null() {
        "rkp: hook install FAILED (fnPtr null)"
    } else if methods[0].fnPtr == hooked_get_extension as *mut c_void {
        "rkp: hook install FAILED (fnPtr unchanged)"
    } else {
        "rkp: hook install OK, original captured"
    });
    if methods[0].fnPtr.is_null() || methods[0].fnPtr == hooked_get_extension as *mut c_void {
        return;
    }
    ORIGINAL.store(methods[0].fnPtr, Ordering::Release);
}

pub(super) fn selected(process: Option<&str>) -> bool {
    process == Some(TARGET_PACKAGE)
}

pub(super) fn prepare(api: &mut ZygiskApi<'_, V4>, env: &mut JNIEnv<'_>) {
    install_class_hooks(api, env);
}
