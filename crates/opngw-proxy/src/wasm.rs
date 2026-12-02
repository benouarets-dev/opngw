//! In-process `proxy-wasm` (ABI v0.2.1) plugin runtime powered by `wasmi` (PLAN §9.1, M13).
//!
//! Each route plugin is compiled once on snapshot load and executed per request/response phase
//! inside a deterministic fuel-metered, memory-capped (`4 MiB`) sandbox with zero unsafe code.

use std::sync::Arc;

use base64::Engine as _;
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, StatusCode};
use opngw_core::config::{MAX_WASM_MODULE_BYTES, WasmPluginConfig};
use wasmi::{
    Caller, Config, Engine, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder,
};

/// Maximum linear memory a plugin instance may grow to (4 MiB).
const MAX_MEMORY_BYTES: usize = 4 * 1024 * 1024;
/// Maximum size of a single header map or buffer allocated into guest memory (64 KiB).
const MAX_GUEST_SLICE: usize = 64 * 1024;

// `proxy-wasm` status codes (ABI v0.2.1).
const STATUS_OK: i32 = 0;
const STATUS_NOT_FOUND: i32 = 1;
const STATUS_BAD_ARGUMENT: i32 = 2;
const STATUS_INTERNAL_FAILURE: i32 = 10;

// `proxy-wasm` map types.
const MAP_HTTP_REQUEST_HEADERS: i32 = 0;
const MAP_HTTP_RESPONSE_HEADERS: i32 = 2;

// `proxy-wasm` buffer types.
const BUF_PLUGIN_CONFIGURATION: i32 = 7;
const BUF_VM_CONFIGURATION: i32 = 8;

/// A compiled `proxy-wasm` plugin ready for fast per-request instantiation.
pub struct CompiledPlugin {
    name: String,
    engine: Engine,
    module: Module,
    config: Arc<[u8]>,
    fail_open: bool,
    max_fuel: u64,
}

impl std::fmt::Debug for CompiledPlugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledPlugin")
            .field("name", &self.name)
            .field("fail_open", &self.fail_open)
            .field("max_fuel", &self.max_fuel)
            .finish_non_exhaustive()
    }
}

/// Request metadata visible to `proxy-wasm` host functions during the request-headers phase.
#[derive(Debug, Clone)]
pub struct RequestMeta<'a> {
    /// HTTP method (`GET`, `POST`, …).
    pub method: &'a str,
    /// Request path + optional query (`/api/items?a=1`).
    pub path: &'a str,
    /// Normalized host/authority.
    pub host: &'a str,
    /// Client IP address string.
    pub peer: &'a str,
}

/// Synthetic local response requested by a plugin via `proxy_send_local_response`.
#[derive(Debug, Clone)]
pub struct LocalResponse {
    /// HTTP status code (clamped to valid 100–599 range; defaults to 500 if invalid).
    pub status: StatusCode,
    /// Additional response headers.
    pub headers: Vec<(HeaderName, HeaderValue)>,
    /// Response body bytes.
    pub body: Bytes,
}

/// Outcome of executing a route's WASM plugin chain for one phase.
#[derive(Debug)]
pub enum WasmOutcome {
    /// Continue normal proxy processing (headers may have been mutated in place).
    Continue,
    /// Short-circuit the request and return this response immediately.
    Local(LocalResponse),
    /// A fail-closed plugin trapped or exhausted its fuel budget.
    Failed {
        /// Plugin name.
        plugin: String,
        /// Reason for failure (logged internally; never leaked verbatim to clients).
        reason: String,
    },
}

struct HostState {
    limits: StoreLimits,
    plugin_name: String,
    config: Arc<[u8]>,
    method: String,
    path: String,
    host: String,
    peer: String,
    status_code: Option<u16>,
    req_headers: HeaderMap,
    resp_headers: HeaderMap,
    local_response: Option<LocalResponse>,
}

impl CompiledPlugin {
    /// Decodes and compiles a `proxy-wasm` plugin from its configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if base64 decoding fails, size bounds are exceeded, or `wasmi` rejects
    /// the WebAssembly module.
    pub fn compile(cfg: &WasmPluginConfig) -> Result<Self, String> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(cfg.wasm_base64.trim())
            .map_err(|e| format!("wasm plugin {:?}: invalid base64: {e}", cfg.name))?;
        Self::from_wasm_bytes(
            cfg.name.clone(),
            &bytes,
            cfg.config.as_bytes(),
            cfg.fail_open,
            cfg.max_fuel,
        )
    }

    /// Compiles a `proxy-wasm` plugin from raw `.wasm` binary bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the binary is too large, invalid, or fails compilation.
    pub fn from_wasm_bytes(
        name: String,
        bytes: &[u8],
        config: &[u8],
        fail_open: bool,
        max_fuel: u64,
    ) -> Result<Self, String> {
        if bytes.len() > MAX_WASM_MODULE_BYTES {
            return Err(format!("wasm plugin {name:?}: exceeds 512 KiB limit"));
        }
        if !bytes.starts_with(b"\0asm") {
            return Err(format!("wasm plugin {name:?}: missing WebAssembly magic"));
        }
        let mut engine_cfg = Config::default();
        engine_cfg.consume_fuel(true);
        let engine = Engine::new(&engine_cfg);
        let module = Module::new(&engine, bytes)
            .map_err(|e| format!("wasm plugin {name:?}: compilation failed: {e}"))?;
        Ok(Self {
            name,
            engine,
            module,
            config: Arc::from(config),
            fail_open,
            max_fuel,
        })
    }

    /// Plugin name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    fn execute_request(&self, meta: &RequestMeta<'_>, headers: &mut HeaderMap) -> WasmOutcome {
        let state = HostState {
            limits: StoreLimitsBuilder::new()
                .memory_size(MAX_MEMORY_BYTES)
                .instances(1)
                .tables(4)
                .build(),
            plugin_name: self.name.clone(),
            config: Arc::clone(&self.config),
            method: meta.method.to_owned(),
            path: meta.path.to_owned(),
            host: meta.host.to_owned(),
            peer: meta.peer.to_owned(),
            status_code: None,
            req_headers: headers.clone(),
            resp_headers: HeaderMap::new(),
            local_response: None,
        };
        match self.run_phase(state, Phase::RequestHeaders) {
            Ok(done) => {
                if let Some(local) = done.local_response {
                    return WasmOutcome::Local(local);
                }
                *headers = done.req_headers;
                WasmOutcome::Continue
            }
            Err(reason) => {
                tracing::warn!(plugin = %self.name, error = %reason, fail_open = self.fail_open, "wasm request phase failed");
                if self.fail_open {
                    WasmOutcome::Continue
                } else {
                    WasmOutcome::Failed {
                        plugin: self.name.clone(),
                        reason,
                    }
                }
            }
        }
    }

    fn execute_response(&self, status: u16, headers: &mut HeaderMap) -> WasmOutcome {
        let state = HostState {
            limits: StoreLimitsBuilder::new()
                .memory_size(MAX_MEMORY_BYTES)
                .instances(1)
                .tables(4)
                .build(),
            plugin_name: self.name.clone(),
            config: Arc::clone(&self.config),
            method: String::new(),
            path: String::new(),
            host: String::new(),
            peer: String::new(),
            status_code: Some(status),
            req_headers: HeaderMap::new(),
            resp_headers: headers.clone(),
            local_response: None,
        };
        match self.run_phase(state, Phase::ResponseHeaders) {
            Ok(done) => {
                if let Some(local) = done.local_response {
                    return WasmOutcome::Local(local);
                }
                *headers = done.resp_headers;
                WasmOutcome::Continue
            }
            Err(reason) => {
                tracing::warn!(plugin = %self.name, error = %reason, fail_open = self.fail_open, "wasm response phase failed");
                if self.fail_open {
                    WasmOutcome::Continue
                } else {
                    WasmOutcome::Failed {
                        plugin: self.name.clone(),
                        reason,
                    }
                }
            }
        }
    }

    fn run_phase(&self, state: HostState, phase: Phase) -> Result<HostState, String> {
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(self.max_fuel)
            .map_err(|e| format!("set fuel: {e}"))?;

        let mut linker: Linker<HostState> = Linker::new(&self.engine);
        register_host_functions(&mut linker)?;

        let instance = linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|e| format!("instantiate: {e}"))?;

        if let Ok(init) = instance.get_typed_func::<(), ()>(&store, "_initialize") {
            init.call(&mut store, ())
                .map_err(|e| format!("_initialize: {e}"))?;
        }

        // Standard proxy-wasm lifecycle: root context (1) -> configure -> HTTP context (2) -> phase -> done/delete.
        if let Ok(create) =
            instance.get_typed_func::<(i32, i32), ()>(&store, "proxy_on_context_create")
        {
            create
                .call(&mut store, (1, 0))
                .map_err(|e| format!("proxy_on_context_create(root): {e}"))?;
        }
        if let Ok(configure) =
            instance.get_typed_func::<(i32, i32), i32>(&store, "proxy_on_configure")
        {
            let len = i32::try_from(self.config.len()).unwrap_or(i32::MAX);
            configure
                .call(&mut store, (1, len))
                .map_err(|e| format!("proxy_on_configure: {e}"))?;
        }
        if let Ok(create) =
            instance.get_typed_func::<(i32, i32), ()>(&store, "proxy_on_context_create")
        {
            create
                .call(&mut store, (2, 1))
                .map_err(|e| format!("proxy_on_context_create(http): {e}"))?;
        }

        match phase {
            Phase::RequestHeaders => {
                if let Ok(func) = instance
                    .get_typed_func::<(i32, i32, i32), i32>(&store, "proxy_on_request_headers")
                {
                    let count = i32::try_from(store.data().req_headers.len()).unwrap_or(0);
                    func.call(&mut store, (2, count, 1))
                        .map_err(|e| format!("proxy_on_request_headers: {e}"))?;
                }
            }
            Phase::ResponseHeaders => {
                if let Ok(func) = instance
                    .get_typed_func::<(i32, i32, i32), i32>(&store, "proxy_on_response_headers")
                {
                    let count = i32::try_from(store.data().resp_headers.len()).unwrap_or(0);
                    func.call(&mut store, (2, count, 1))
                        .map_err(|e| format!("proxy_on_response_headers: {e}"))?;
                }
            }
        }

        if let Ok(done) = instance.get_typed_func::<i32, i32>(&store, "proxy_on_done") {
            let _ = done.call(&mut store, 2);
        }
        if let Ok(delete) = instance.get_typed_func::<i32, ()>(&store, "proxy_on_delete") {
            let _ = delete.call(&mut store, 2);
        }

        Ok(store.into_data())
    }
}

#[derive(Clone, Copy)]
enum Phase {
    RequestHeaders,
    ResponseHeaders,
}

/// Runs a route's compiled `proxy-wasm` plugin chain for incoming request headers.
#[must_use]
pub fn run_request_headers(
    plugins: &[Arc<CompiledPlugin>],
    meta: &RequestMeta<'_>,
    headers: &mut HeaderMap,
) -> WasmOutcome {
    for plugin in plugins {
        match plugin.execute_request(meta, headers) {
            WasmOutcome::Continue => {}
            other => return other,
        }
    }
    WasmOutcome::Continue
}

/// Runs a route's compiled `proxy-wasm` plugin chain for upstream response headers.
#[must_use]
pub fn run_response_headers(
    plugins: &[Arc<CompiledPlugin>],
    status: u16,
    headers: &mut HeaderMap,
) -> WasmOutcome {
    for plugin in plugins {
        match plugin.execute_response(status, headers) {
            WasmOutcome::Continue => {}
            other => return other,
        }
    }
    WasmOutcome::Continue
}

// ----------------------------------------------------------------------------- Host ABI helpers

fn guest_memory(caller: &mut Caller<'_, HostState>) -> Option<Memory> {
    caller
        .get_export("memory")
        .and_then(wasmi::Extern::into_memory)
}

fn read_guest(caller: &mut Caller<'_, HostState>, ptr: i32, len: i32) -> Option<Vec<u8>> {
    let start = usize::try_from(ptr).ok()?;
    let count = usize::try_from(len).ok()?;
    if count > MAX_GUEST_SLICE {
        return None;
    }
    let mem = guest_memory(caller)?;
    let mut buf = vec![0u8; count];
    mem.read(&*caller, start, &mut buf).ok()?;
    Some(buf)
}

fn write_guest_slice(
    caller: &mut Caller<'_, HostState>,
    data: &[u8],
    out_ptr_ptr: i32,
    out_len_ptr: i32,
) -> i32 {
    if data.len() > MAX_GUEST_SLICE {
        return STATUS_INTERNAL_FAILURE;
    }
    let Some(alloc) = caller
        .get_export("proxy_on_memory_allocate")
        .or_else(|| caller.get_export("malloc"))
        .and_then(wasmi::Extern::into_func)
        .and_then(|f| f.typed::<i32, i32>(&*caller).ok())
    else {
        return STATUS_INTERNAL_FAILURE;
    };
    let Ok(len_i32) = i32::try_from(data.len()) else {
        return STATUS_INTERNAL_FAILURE;
    };
    let Ok(guest_ptr) = alloc.call(&mut *caller, len_i32) else {
        return STATUS_INTERNAL_FAILURE;
    };
    let (Ok(dst), Ok(ptr_out), Ok(len_out)) = (
        usize::try_from(guest_ptr),
        usize::try_from(out_ptr_ptr),
        usize::try_from(out_len_ptr),
    ) else {
        return STATUS_BAD_ARGUMENT;
    };
    let Some(mem) = guest_memory(caller) else {
        return STATUS_INTERNAL_FAILURE;
    };
    if mem.write(&mut *caller, dst, data).is_err()
        || mem
            .write(&mut *caller, ptr_out, &guest_ptr.to_le_bytes())
            .is_err()
        || mem
            .write(&mut *caller, len_out, &len_i32.to_le_bytes())
            .is_err()
    {
        return STATUS_INTERNAL_FAILURE;
    }
    STATUS_OK
}

fn encode_pairs(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    let count = u32::try_from(pairs.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&count.to_le_bytes());
    for (k, v) in pairs {
        out.extend_from_slice(&u32::try_from(k.len()).unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&u32::try_from(v.len()).unwrap_or(0).to_le_bytes());
    }
    for (k, v) in pairs {
        out.extend_from_slice(k.as_bytes());
        out.push(0);
        out.extend_from_slice(v.as_bytes());
        out.push(0);
    }
    out
}

fn decode_pairs(bytes: &[u8]) -> Vec<(HeaderName, HeaderValue)> {
    if bytes.len() < 4 {
        return Vec::new();
    }
    let count = usize::try_from(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        .unwrap_or(0)
        .min(64);
    let header_table_end = 4usize.saturating_add(count.saturating_mul(8));
    if header_table_end > bytes.len() {
        return Vec::new();
    }
    let mut sizes = Vec::with_capacity(count);
    for i in 0..count {
        let base = 4 + i * 8;
        let klen = u32::from_le_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
        ]) as usize;
        let vlen = u32::from_le_bytes([
            bytes[base + 4],
            bytes[base + 5],
            bytes[base + 6],
            bytes[base + 7],
        ]) as usize;
        sizes.push((klen, vlen));
    }
    let mut cursor = header_table_end;
    let mut out = Vec::with_capacity(count);
    for (klen, vlen) in sizes {
        let k_end = cursor.saturating_add(klen);
        let v_start = k_end.saturating_add(1);
        let v_end = v_start.saturating_add(vlen);
        if v_end > bytes.len() {
            break;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(&bytes[cursor..k_end]),
            HeaderValue::from_bytes(&bytes[v_start..v_end]),
        ) {
            out.push((name, val));
        }
        cursor = v_end.saturating_add(1);
    }
    out
}

fn lookup_header_value(state: &HostState, map_type: i32, key: &str) -> Option<String> {
    match map_type {
        MAP_HTTP_REQUEST_HEADERS => match key {
            ":method" => Some(state.method.clone()),
            ":path" => Some(state.path.clone()),
            ":authority" => Some(state.host.clone()),
            ":scheme" => Some("https".to_owned()),
            _ => state
                .req_headers
                .get(key)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
        },
        MAP_HTTP_RESPONSE_HEADERS => match key {
            ":status" => state.status_code.map(|s| s.to_string()),
            _ => state
                .resp_headers
                .get(key)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
        },
        _ => None,
    }
}

fn mutate_header(
    state: &mut HostState,
    map_type: i32,
    key: &str,
    value: Option<&str>,
    replace: bool,
) -> i32 {
    if key.starts_with(':') {
        return STATUS_BAD_ARGUMENT;
    }
    let Ok(name) = HeaderName::from_bytes(key.as_bytes()) else {
        return STATUS_BAD_ARGUMENT;
    };
    let map = match map_type {
        MAP_HTTP_REQUEST_HEADERS => &mut state.req_headers,
        MAP_HTTP_RESPONSE_HEADERS => &mut state.resp_headers,
        _ => return STATUS_BAD_ARGUMENT,
    };
    match value {
        None => {
            map.remove(&name);
            STATUS_OK
        }
        Some(v) => {
            let Ok(val) = HeaderValue::from_str(v) else {
                return STATUS_BAD_ARGUMENT;
            };
            if replace {
                map.insert(name, val);
            } else {
                map.append(name, val);
            }
            STATUS_OK
        }
    }
}

fn register_host_functions(linker: &mut Linker<HostState>) -> Result<(), String> {
    linker
        .func_wrap(
            "env",
            "proxy_log",
            |mut caller: Caller<'_, HostState>, level: i32, ptr: i32, len: i32| -> i32 {
                if let Some(bytes) = read_guest(&mut caller, ptr, len) {
                    let msg = String::from_utf8_lossy(&bytes);
                    tracing::debug!(plugin = %caller.data().plugin_name, level, message = %msg, "proxy_log");
                }
                STATUS_OK
            },
        )
        .map_err(|e| e.to_string())?;

    register_header_read_functions(linker)?;
    register_header_write_functions(linker)?;
    register_buffer_and_response_functions(linker)?;
    register_property_and_lifecycle_functions(linker)
}

fn register_header_read_functions(linker: &mut Linker<HostState>) -> Result<(), String> {
    linker
        .func_wrap(
            "env",
            "proxy_get_header_map_value",
            |mut caller: Caller<'_, HostState>,
             map_type: i32,
             k_ptr: i32,
             k_len: i32,
             v_ptr: i32,
             v_len: i32|
             -> i32 {
                let Some(key_bytes) = read_guest(&mut caller, k_ptr, k_len) else {
                    return STATUS_BAD_ARGUMENT;
                };
                let Ok(key) = std::str::from_utf8(&key_bytes) else {
                    return STATUS_BAD_ARGUMENT;
                };
                let Some(value) = lookup_header_value(caller.data(), map_type, key) else {
                    return STATUS_NOT_FOUND;
                };
                write_guest_slice(&mut caller, value.as_bytes(), v_ptr, v_len)
            },
        )
        .map_err(|e| e.to_string())?;

    linker
        .func_wrap(
            "env",
            "proxy_get_header_map_pairs",
            |mut caller: Caller<'_, HostState>, map_type: i32, out_ptr: i32, out_len: i32| -> i32 {
                let encoded = {
                    let map = match map_type {
                        MAP_HTTP_REQUEST_HEADERS => &caller.data().req_headers,
                        MAP_HTTP_RESPONSE_HEADERS => &caller.data().resp_headers,
                        _ => return STATUS_BAD_ARGUMENT,
                    };
                    let pairs: Vec<(&str, &str)> = map
                        .iter()
                        .filter_map(|(k, v)| Some((k.as_str(), v.to_str().ok()?)))
                        .collect();
                    encode_pairs(&pairs)
                };
                write_guest_slice(&mut caller, &encoded, out_ptr, out_len)
            },
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn register_header_write_functions(linker: &mut Linker<HostState>) -> Result<(), String> {
    linker
        .func_wrap(
            "env",
            "proxy_add_header_map_value",
            |mut caller: Caller<'_, HostState>,
             map_type: i32,
             k_ptr: i32,
             k_len: i32,
             v_ptr: i32,
             v_len: i32|
             -> i32 {
                let (Some(kb), Some(vb)) = (
                    read_guest(&mut caller, k_ptr, k_len),
                    read_guest(&mut caller, v_ptr, v_len),
                ) else {
                    return STATUS_BAD_ARGUMENT;
                };
                let (Ok(k), Ok(v)) = (std::str::from_utf8(&kb), std::str::from_utf8(&vb)) else {
                    return STATUS_BAD_ARGUMENT;
                };
                mutate_header(caller.data_mut(), map_type, k, Some(v), false)
            },
        )
        .map_err(|e| e.to_string())?;

    linker
        .func_wrap(
            "env",
            "proxy_replace_header_map_value",
            |mut caller: Caller<'_, HostState>,
             map_type: i32,
             k_ptr: i32,
             k_len: i32,
             v_ptr: i32,
             v_len: i32|
             -> i32 {
                let (Some(kb), Some(vb)) = (
                    read_guest(&mut caller, k_ptr, k_len),
                    read_guest(&mut caller, v_ptr, v_len),
                ) else {
                    return STATUS_BAD_ARGUMENT;
                };
                let (Ok(k), Ok(v)) = (std::str::from_utf8(&kb), std::str::from_utf8(&vb)) else {
                    return STATUS_BAD_ARGUMENT;
                };
                mutate_header(caller.data_mut(), map_type, k, Some(v), true)
            },
        )
        .map_err(|e| e.to_string())?;

    linker
        .func_wrap(
            "env",
            "proxy_remove_header_map_value",
            |mut caller: Caller<'_, HostState>, map_type: i32, k_ptr: i32, k_len: i32| -> i32 {
                let Some(kb) = read_guest(&mut caller, k_ptr, k_len) else {
                    return STATUS_BAD_ARGUMENT;
                };
                let Ok(k) = std::str::from_utf8(&kb) else {
                    return STATUS_BAD_ARGUMENT;
                };
                mutate_header(caller.data_mut(), map_type, k, None, true)
            },
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn register_buffer_and_response_functions(linker: &mut Linker<HostState>) -> Result<(), String> {
    linker
        .func_wrap(
            "env",
            "proxy_get_buffer_bytes",
            |mut caller: Caller<'_, HostState>,
             buf_type: i32,
             start: i32,
             max_size: i32,
             out_ptr: i32,
             out_len: i32|
             -> i32 {
                let (Ok(offset), Ok(max_len)) = (usize::try_from(start), usize::try_from(max_size))
                else {
                    return STATUS_BAD_ARGUMENT;
                };
                let slice = match buf_type {
                    BUF_PLUGIN_CONFIGURATION | BUF_VM_CONFIGURATION => {
                        let cfg = &caller.data().config;
                        let end = offset.saturating_add(max_len).min(cfg.len());
                        if offset > cfg.len() {
                            return STATUS_BAD_ARGUMENT;
                        }
                        cfg[offset..end].to_vec()
                    }
                    _ => return STATUS_NOT_FOUND,
                };
                write_guest_slice(&mut caller, &slice, out_ptr, out_len)
            },
        )
        .map_err(|e| e.to_string())?;

    linker
        .func_wrap(
            "env",
            "proxy_send_local_response",
            |mut caller: Caller<'_, HostState>,
             status_code: i32,
             _details_ptr: i32,
             _details_len: i32,
             body_ptr: i32,
             body_len: i32,
             hdrs_ptr: i32,
             hdrs_len: i32,
             _grpc_status: i32|
             -> i32 {
                let body = if body_len > 0 {
                    read_guest(&mut caller, body_ptr, body_len).unwrap_or_default()
                } else {
                    Vec::new()
                };
                let headers = if hdrs_len > 0 {
                    read_guest(&mut caller, hdrs_ptr, hdrs_len).map_or_default(|b| decode_pairs(&b))
                } else {
                    Vec::new()
                };
                let status = u16::try_from(status_code)
                    .ok()
                    .and_then(|c| StatusCode::from_u16(c).ok())
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                caller.data_mut().local_response = Some(LocalResponse {
                    status,
                    headers,
                    body: Bytes::from(body),
                });
                STATUS_OK
            },
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn register_property_and_lifecycle_functions(linker: &mut Linker<HostState>) -> Result<(), String> {
    linker
        .func_wrap(
            "env",
            "proxy_get_property",
            |mut caller: Caller<'_, HostState>,
             path_ptr: i32,
             path_len: i32,
             out_ptr: i32,
             out_len: i32|
             -> i32 {
                let Some(path_bytes) = read_guest(&mut caller, path_ptr, path_len) else {
                    return STATUS_BAD_ARGUMENT;
                };
                // proxy-wasm encodes property paths as NUL-separated segments (e.g. "request\0path").
                let key = String::from_utf8_lossy(&path_bytes).replace('\0', ".");
                let val = match key.as_str() {
                    "request.path" => caller.data().path.clone(),
                    "request.method" => caller.data().method.clone(),
                    "request.host" => caller.data().host.clone(),
                    "source.address" => caller.data().peer.clone(),
                    "plugin_root_id" => caller.data().plugin_name.clone(),
                    _ => return STATUS_NOT_FOUND,
                };
                write_guest_slice(&mut caller, val.as_bytes(), out_ptr, out_len)
            },
        )
        .map_err(|e| e.to_string())?;

    linker
        .func_wrap(
            "env",
            "proxy_get_current_time_nanoseconds",
            |mut caller: Caller<'_, HostState>, out_ptr: i32| -> i32 {
                let Ok(dst) = usize::try_from(out_ptr) else {
                    return STATUS_BAD_ARGUMENT;
                };
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0u64, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
                let Some(mem) = guest_memory(&mut caller) else {
                    return STATUS_INTERNAL_FAILURE;
                };
                if mem.write(&mut caller, dst, &nanos.to_le_bytes()).is_err() {
                    return STATUS_INTERNAL_FAILURE;
                }
                STATUS_OK
            },
        )
        .map_err(|e| e.to_string())?;

    linker
        .func_wrap(
            "env",
            "proxy_set_effective_context",
            |_caller: Caller<'_, HostState>, _ctx: i32| -> i32 { STATUS_OK },
        )
        .map_err(|e| e.to_string())?;

    linker
        .func_wrap(
            "env",
            "proxy_done",
            |_caller: Caller<'_, HostState>| -> i32 { STATUS_OK },
        )
        .map_err(|e| e.to_string())?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile_wat(
        name: &str,
        wat: &str,
        config: &str,
        fail_open: bool,
        max_fuel: u64,
    ) -> Arc<CompiledPlugin> {
        let wasm = wat::parse_str(wat).unwrap();
        Arc::new(
            CompiledPlugin::from_wasm_bytes(
                name.into(),
                &wasm,
                config.as_bytes(),
                fail_open,
                max_fuel,
            )
            .unwrap(),
        )
    }

    #[test]
    fn request_and_response_header_mutation_from_plugin_config() {
        // Reads PluginConfiguration via proxy_get_buffer_bytes and writes it into `x-wasm-tag`
        // on requests and `x-wasm-resp` on responses.
        let wat = r#"
            (module
              (import "env" "proxy_get_buffer_bytes" (func $get_buf (param i32 i32 i32 i32 i32) (result i32)))
              (import "env" "proxy_replace_header_map_value" (func $set_hdr (param i32 i32 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (global $bump (mut i32) (i32.const 256))
              (data (i32.const 0) "x-wasm-tag")
              (data (i32.const 32) "x-wasm-resp")
              (data (i32.const 64) "verified")
              (func (export "proxy_on_memory_allocate") (param $n i32) (result i32)
                (local $p i32)
                (local.set $p (global.get $bump))
                (global.set $bump (i32.add (local.get $p) (local.get $n)))
                (local.get $p))
              (func (export "proxy_on_request_headers") (param i32 i32 i32) (result i32)
                ;; Read PluginConfiguration (type 7) into out_ptr=128, out_len=132
                (drop (call $get_buf (i32.const 7) (i32.const 0) (i32.const 128) (i32.const 128) (i32.const 132)))
                (drop (call $set_hdr (i32.const 0) (i32.const 0) (i32.const 10) (i32.load (i32.const 128)) (i32.load (i32.const 132))))
                (i32.const 0))
              (func (export "proxy_on_response_headers") (param i32 i32 i32) (result i32)
                (drop (call $set_hdr (i32.const 2) (i32.const 32) (i32.const 11) (i32.const 64) (i32.const 8)))
                (i32.const 0))
            )
        "#;
        let plugin = compile_wat("header-tagger", wat, "edge-v1", false, 100_000);
        let meta = RequestMeta {
            method: "GET",
            path: "/items",
            host: "api.example.com",
            peer: "203.0.113.10",
        };
        let mut req_headers = HeaderMap::new();
        assert!(matches!(
            run_request_headers(&[Arc::clone(&plugin)], &meta, &mut req_headers),
            WasmOutcome::Continue
        ));
        assert_eq!(req_headers.get("x-wasm-tag").unwrap(), "edge-v1");

        let mut resp_headers = HeaderMap::new();
        assert!(matches!(
            run_response_headers(&[plugin], 200, &mut resp_headers),
            WasmOutcome::Continue
        ));
        assert_eq!(resp_headers.get("x-wasm-resp").unwrap(), "verified");
    }

    #[test]
    fn plugin_can_short_circuit_with_local_response() {
        let wat = r#"
            (module
              (import "env" "proxy_send_local_response" (func $send (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "blocked-by-wasm")
              (func (export "proxy_on_request_headers") (param i32 i32 i32) (result i32)
                (drop (call $send (i32.const 403) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 15) (i32.const 0) (i32.const 0) (i32.const -1)))
                (i32.const 1))
            )
        "#;
        let plugin = compile_wat("blocker", wat, "", false, 100_000);
        let meta = RequestMeta {
            method: "GET",
            path: "/secret",
            host: "api.example.com",
            peer: "203.0.113.10",
        };
        let mut headers = HeaderMap::new();
        match run_request_headers(&[plugin], &meta, &mut headers) {
            WasmOutcome::Local(local) => {
                assert_eq!(local.status, StatusCode::FORBIDDEN);
                assert_eq!(&local.body[..], b"blocked-by-wasm");
            }
            other => panic!("expected LocalResponse, got {other:?}"),
        }
    }

    #[test]
    fn fuel_exhaustion_traps_infinite_loop_and_respects_fail_open() {
        let wat = r#"
            (module
              (memory (export "memory") 1)
              (func (export "proxy_on_request_headers") (param i32 i32 i32) (result i32)
                (loop $spin (br $spin))
                (i32.const 0))
            )
        "#;
        let closed = compile_wat("spinner", wat, "", false, 5_000);
        let open = compile_wat("spinner-open", wat, "", true, 5_000);
        let meta = RequestMeta {
            method: "GET",
            path: "/",
            host: "example.com",
            peer: "127.0.0.1",
        };
        let mut headers = HeaderMap::new();
        assert!(matches!(
            run_request_headers(&[closed], &meta, &mut headers),
            WasmOutcome::Failed { .. }
        ));
        assert!(matches!(
            run_request_headers(&[open], &meta, &mut headers),
            WasmOutcome::Continue
        ));
    }
}
