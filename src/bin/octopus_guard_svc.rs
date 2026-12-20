//! Optional Elevated Windows Guard Service (`octopus-guard-svc`).
//!
//! Runs as `NT AUTHORITY\SYSTEM` while `start.exe` and the Web UI remain de-elevated.
//! Exposes the hardened named pipe `\\.\pipe\AgentOctopusGuardSvc` (SDDL DACL +
//! session-nonce HMAC) providing:
//! - Live WFP virtual-patch / KillSwitch enforcement and `FwpmFilterEnum0` read-back
//! - `NetworkIsolationSetAppContainerConfig` loopback exemption for de-elevated `--sandbox strict`
//! - Real-time Windows ETW consumer (`StartTraceW` / `EnableTraceEx2` / `OpenTraceW` / `ProcessTrace`)
//!   for Kernel-Process, Kernel-File, Kernel-Network, and DNS-Client providers.

#[cfg(target_os = "windows")]
mod win_svc {
    use agent_octopus::security::guard_service::{
        build_guard_pipe_sddl, guard_hmac_key_path, provision_guard_hmac_key,
        resolve_authorized_user_sid, run_guard_pipe_server_loop, GuardEtwEvent, GuardPipeRequest,
        GuardPipeResponse, GuardServiceHandler, GUARD_PIPE_PATH, GUARD_SERVICE_NAME,
    };
    use agent_octopus::security::host_network_isolation::{
        apply_virtual_patch_perimeter_shield_with_options, disarm_virtual_patch_perimeter_shield,
        WfpKernelSession, WFP_RULE_PREFIX, WFP_VPATCH_RULE_PREFIX,
    };
    use agent_octopus::security::siquery::record_guard_etw_event;
    use agent_octopus::security::virtual_patch_shield::current_shield_posture;
    use agent_octopus::security::windows_sandbox::add_appcontainer_loopback_exemption_by_sid;
    use agent_octopus::security::{ExecEvent, EXEC_SENSOR_BUFFER};
    use agent_octopus::service::execute_host_disarm_unauthenticated;
    use parking_lot::Mutex;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tracing::{error, info, warn};
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS, NO_ERROR};
    use windows_sys::Win32::System::Diagnostics::Etw::{
        CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
        CONTROLTRACE_HANDLE, ENABLE_TRACE_PARAMETERS, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
        EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD,
        PROCESS_TRACE_MODE_REAL_TIME, WNODE_FLAG_TRACED_GUID,
    };
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
        SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW,
        SERVICE_WIN32_OWN_PROCESS,
    };

    const ETW_SESSION_NAME: &str = "AgentOctopusGuardETW";
    const MAX_GUARD_ETW_EVENTS: usize = 1024;
    const TRACE_LEVEL_INFORMATION: u8 = 4;

    // Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
    const GUID_KERNEL_PROCESS: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
    // Microsoft-Windows-Kernel-File {EDD08927-9CC4-4E65-B970-C2560FB5C289}
    const GUID_KERNEL_FILE: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
    // Microsoft-Windows-Kernel-Network {7DD42A49-5329-4832-8DFD-43D979153A88}
    const GUID_KERNEL_NETWORK: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
    // Microsoft-Windows-DNS-Client {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}
    const GUID_DNS_CLIENT: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);

    static SCM_STATUS_HANDLE: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());
    static SVC_STOP_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();
    static ETW_ACTIVE: AtomicBool = AtomicBool::new(false);
    static ETW_RING: OnceLock<Mutex<VecDeque<GuardEtwEvent>>> = OnceLock::new();

    fn stop_flag() -> Arc<AtomicBool> {
        Arc::clone(SVC_STOP_FLAG.get_or_init(|| Arc::new(AtomicBool::new(false))))
    }

    fn etw_ring() -> &'static Mutex<VecDeque<GuardEtwEvent>> {
        ETW_RING.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_GUARD_ETW_EVENTS)))
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn guids_equal(a: &GUID, b: &GUID) -> bool {
        a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
    }

    fn filetime_to_unix_secs(ft: i64) -> u64 {
        if ft <= 0 {
            return SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
        }
        let ticks = (ft as u64).saturating_sub(116_444_736_000_000_000);
        ticks / 10_000_000
    }

    unsafe extern "system" fn etw_event_record_callback(event_record: *mut EVENT_RECORD) {
        if event_record.is_null() {
            return;
        }
        let rec = &*event_record;
        let pid = rec.EventHeader.ProcessId;
        let tid = rec.EventHeader.ThreadId;
        let event_id = rec.EventHeader.EventDescriptor.Id;
        let prov = rec.EventHeader.ProviderId;
        let ts_unix = filetime_to_unix_secs(rec.EventHeader.TimeStamp);

        let kind = if guids_equal(&prov, &GUID_KERNEL_PROCESS) {
            "etw_process"
        } else if guids_equal(&prov, &GUID_KERNEL_FILE) {
            "etw_file"
        } else if guids_equal(&prov, &GUID_KERNEL_NETWORK) {
            "etw_network"
        } else if guids_equal(&prov, &GUID_DNS_CLIENT) {
            "etw_dns"
        } else {
            "etw_other"
        };

        let detail = format!("provider={kind} event_id={event_id} pid={pid} tid={tid}");
        let ev = GuardEtwEvent {
            pid,
            kind: kind.to_string(),
            detail: detail.clone(),
            timestamp_unix: ts_unix,
        };

        {
            let mut ring = etw_ring().lock();
            if ring.len() >= MAX_GUARD_ETW_EVENTS {
                ring.pop_front();
            }
            ring.push_back(ev);
        }

        // Mirror into local process telemetry rings for in-process diagnostics.
        if kind == "etw_process" {
            EXEC_SENSOR_BUFFER.push(ExecEvent {
                pid,
                ppid: 0,
                image_path: format!("pid:{pid}"),
                cmdline: detail.clone(),
                timestamp_ns: ts_unix.saturating_mul(1_000_000_000),
                uid: None,
                euid: None,
                exit_code: None,
            });
        }
        if matches!(kind, "etw_process" | "etw_file" | "etw_network" | "etw_dns") {
            let _ = record_guard_etw_event(pid, kind, &detail, ts_unix);
        }
    }

    struct EtwSessionGuard {
        session_handle: CONTROLTRACE_HANDLE,
        trace_handle: PROCESSTRACE_HANDLE,
        session_name_w: Vec<u16>,
    }

    impl EtwSessionGuard {
        fn start() -> Result<Self, String> {
            let session_name_w = to_wide(ETW_SESSION_NAME);
            let name_bytes = session_name_w.len() * std::mem::size_of::<u16>();
            let prop_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
            let total_size = prop_size + name_bytes + 64;
            let mut buf = vec![0u8; total_size];

            let init_props = |buf: &mut Vec<u8>| {
                buf.fill(0);
                let props = unsafe { &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
                props.Wnode.BufferSize = total_size as u32;
                props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
                props.Wnode.ClientContext = 1; // QPC clock resolution
                props.BufferSize = 64;
                props.MinimumBuffers = 4;
                props.MaximumBuffers = 32;
                props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
                props.FlushTimer = 1;
                props.LoggerNameOffset = prop_size as u32;
            };

            init_props(&mut buf);
            let mut session_handle = CONTROLTRACE_HANDLE { Value: 0 };
            let mut rc = unsafe {
                StartTraceW(
                    &mut session_handle,
                    session_name_w.as_ptr(),
                    buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                )
            };
            if rc == ERROR_ALREADY_EXISTS {
                init_props(&mut buf);
                let _ = unsafe {
                    ControlTraceW(
                        CONTROLTRACE_HANDLE { Value: 0 },
                        session_name_w.as_ptr(),
                        buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                        EVENT_TRACE_CONTROL_STOP,
                    )
                };
                init_props(&mut buf);
                rc = unsafe {
                    StartTraceW(
                        &mut session_handle,
                        session_name_w.as_ptr(),
                        buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                    )
                };
            }
            if rc != ERROR_SUCCESS {
                return Err(format!("StartTraceW failed with Win32 error {rc}"));
            }

            let enable_params = ENABLE_TRACE_PARAMETERS {
                Version: 2,
                EnableProperty: 0,
                ControlFlags: 0,
                SourceId: GUID::from_u128(0),
                EnableFilterDesc: std::ptr::null_mut(),
                FilterDescCount: 0,
            };

            let mut enabled_any = false;
            for (label, guid) in [
                ("Kernel-Process", GUID_KERNEL_PROCESS),
                ("Kernel-File", GUID_KERNEL_FILE),
                ("Kernel-Network", GUID_KERNEL_NETWORK),
                ("DNS-Client", GUID_DNS_CLIENT),
            ] {
                let erc = unsafe {
                    EnableTraceEx2(
                        session_handle,
                        &guid,
                        EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                        TRACE_LEVEL_INFORMATION,
                        u64::MAX,
                        0,
                        0,
                        &enable_params,
                    )
                };
                if erc == ERROR_SUCCESS {
                    enabled_any = true;
                } else {
                    warn!("ETW EnableTraceEx2({label}) returned Win32 error {erc}");
                }
            }
            if !enabled_any {
                init_props(&mut buf);
                let _ = unsafe {
                    ControlTraceW(
                        session_handle,
                        session_name_w.as_ptr(),
                        buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                        EVENT_TRACE_CONTROL_STOP,
                    )
                };
                return Err("EnableTraceEx2 failed for all ETW providers".to_string());
            }

            let mut logger_name_buf = session_name_w.clone();
            let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
            logfile.LoggerName = logger_name_buf.as_mut_ptr();
            logfile.Anonymous1.ProcessTraceMode =
                PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.Anonymous2.EventRecordCallback = Some(etw_event_record_callback);

            let trace_handle = unsafe { OpenTraceW(&mut logfile) };
            if trace_handle.Value == u64::MAX {
                let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
                init_props(&mut buf);
                let _ = unsafe {
                    ControlTraceW(
                        session_handle,
                        session_name_w.as_ptr(),
                        buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                        EVENT_TRACE_CONTROL_STOP,
                    )
                };
                return Err(format!("OpenTraceW failed with Win32 error {err}"));
            }

            ETW_ACTIVE.store(true, Ordering::SeqCst);
            let th_val = trace_handle.Value;
            std::thread::spawn(move || {
                let handle = PROCESSTRACE_HANDLE { Value: th_val };
                let rc = unsafe { ProcessTrace(&handle, 1, std::ptr::null(), std::ptr::null()) };
                if rc != ERROR_SUCCESS {
                    warn!("ETW ProcessTrace exited with status {rc}");
                }
                ETW_ACTIVE.store(false, Ordering::SeqCst);
                let _ = unsafe { CloseTrace(handle) };
            });

            Ok(Self {
                session_handle,
                trace_handle,
                session_name_w,
            })
        }
    }

    impl Drop for EtwSessionGuard {
        fn drop(&mut self) {
            ETW_ACTIVE.store(false, Ordering::SeqCst);
            let prop_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
            let name_bytes = self.session_name_w.len() * std::mem::size_of::<u16>();
            let total_size = prop_size + name_bytes + 64;
            let mut buf = vec![0u8; total_size];
            let props = unsafe { &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
            props.Wnode.BufferSize = total_size as u32;
            props.LoggerNameOffset = prop_size as u32;
            unsafe {
                let _ = ControlTraceW(
                    self.session_handle,
                    self.session_name_w.as_ptr(),
                    buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                    EVENT_TRACE_CONTROL_STOP,
                );
                let _ = CloseTrace(self.trace_handle);
            }
        }
    }

    struct GuardSvcEngine;

    impl GuardSvcEngine {
        fn read_live_wfp_filter_count() -> Result<usize, String> {
            let session = WfpKernelSession::open().map_err(|e| format!("{e}"))?;
            let vpatch = session.enumerate_prefixed_filter_ids(WFP_VPATCH_RULE_PREFIX);
            let killswitch = session.enumerate_prefixed_filter_ids(WFP_RULE_PREFIX);
            Ok(vpatch.len().saturating_add(killswitch.len()))
        }
    }

    impl GuardServiceHandler for GuardSvcEngine {
        fn handle_request(&self, req: GuardPipeRequest) -> GuardPipeResponse {
            let etw_active = ETW_ACTIVE.load(Ordering::SeqCst);
            match req {
                GuardPipeRequest::Ping | GuardPipeRequest::GetWfpReadback => {
                    match Self::read_live_wfp_filter_count() {
                        Ok(count) => GuardPipeResponse {
                            ok: true,
                            wfp_active_filter_count: count,
                            etw_session_active: etw_active,
                            appcontainer_loopback_ready: true,
                            loopback_exemption_granted: false,
                            etw_events: Vec::new(),
                            detail: format!(
                                "Live BFE FwpmFilterEnum0 readback verified ({count} active AgentOctopus filters, etw_active={etw_active})"
                            ),
                        },
                        Err(e) => GuardPipeResponse {
                            ok: false,
                            wfp_active_filter_count: 0,
                            etw_session_active: etw_active,
                            appcontainer_loopback_ready: true,
                            loopback_exemption_granted: false,
                            etw_events: Vec::new(),
                            detail: format!("Live BFE readback failed: {e}"),
                        },
                    }
                }
                GuardPipeRequest::QueryEtwEvents { max_events } => {
                    let ring = etw_ring().lock();
                    let take = max_events.clamp(1, MAX_GUARD_ETW_EVENTS);
                    let skip = ring.len().saturating_sub(take);
                    let events: Vec<GuardEtwEvent> = ring.iter().skip(skip).cloned().collect();
                    let wfp_count = Self::read_live_wfp_filter_count().unwrap_or(0);
                    GuardPipeResponse {
                        ok: true,
                        wfp_active_filter_count: wfp_count,
                        etw_session_active: etw_active,
                        appcontainer_loopback_ready: true,
                        loopback_exemption_granted: false,
                        etw_events: events,
                        detail: "ETW ring snapshot".to_string(),
                    }
                }
                GuardPipeRequest::SetAppContainerLoopback {
                    package_moniker,
                    sid_str,
                } => {
                    let wfp_count = Self::read_live_wfp_filter_count().unwrap_or(0);
                    match add_appcontainer_loopback_exemption_by_sid(&sid_str) {
                        Ok(granted) => GuardPipeResponse {
                            ok: granted,
                            wfp_active_filter_count: wfp_count,
                            etw_session_active: etw_active,
                            appcontainer_loopback_ready: true,
                            loopback_exemption_granted: granted,
                            etw_events: Vec::new(),
                            detail: format!(
                                "NetworkIsolationSetAppContainerConfig granted loopback exemption for '{}' ({})",
                                package_moniker, sid_str
                            ),
                        },
                        Err(e) => GuardPipeResponse {
                            ok: false,
                            wfp_active_filter_count: wfp_count,
                            etw_session_active: etw_active,
                            appcontainer_loopback_ready: false,
                            loopback_exemption_granted: false,
                            etw_events: Vec::new(),
                            detail: e,
                        },
                    }
                }
                GuardPipeRequest::ApplyWfpVirtualPatch { preserved_ports } => {
                    let posture = current_shield_posture();
                    match apply_virtual_patch_perimeter_shield_with_options(
                        &posture,
                        &preserved_ports,
                        false,
                    ) {
                        Ok(receipt) => {
                            let wfp_count = Self::read_live_wfp_filter_count().unwrap_or(0);
                            GuardPipeResponse {
                                ok: receipt.os_enforcement_applied && receipt.readback_verified,
                                wfp_active_filter_count: wfp_count,
                                etw_session_active: etw_active,
                                appcontainer_loopback_ready: true,
                                loopback_exemption_granted: false,
                                etw_events: Vec::new(),
                                detail: format!(
                                    "WFP virtual-patch applied (os_enforced={}, readback_verified={}, count={wfp_count})",
                                    receipt.os_enforcement_applied, receipt.readback_verified
                                ),
                            }
                        }
                        Err(e) => GuardPipeResponse {
                            ok: false,
                            wfp_active_filter_count: 0,
                            etw_session_active: etw_active,
                            appcontainer_loopback_ready: true,
                            loopback_exemption_granted: false,
                            etw_events: Vec::new(),
                            detail: format!("ApplyWfpVirtualPatch failed: {e}"),
                        },
                    }
                }
                GuardPipeRequest::DisarmWfpVirtualPatch => {
                    let res = disarm_virtual_patch_perimeter_shield(false);
                    let wfp_count = Self::read_live_wfp_filter_count().unwrap_or(0);
                    GuardPipeResponse {
                        ok: res.is_ok(),
                        wfp_active_filter_count: wfp_count,
                        etw_session_active: etw_active,
                        appcontainer_loopback_ready: true,
                        loopback_exemption_granted: false,
                        etw_events: Vec::new(),
                        detail: match res {
                            Ok(_) => "WFP virtual-patch disarmed".to_string(),
                            Err(e) => format!("DisarmWfpVirtualPatch failed: {e}"),
                        },
                    }
                }
            }
        }
    }

    fn run_guard_runtime() {
        let stop = stop_flag();
        let user_sid = resolve_authorized_user_sid();
        let key = match provision_guard_hmac_key(&guard_hmac_key_path(), user_sid.as_deref()) {
            Ok(k) => k,
            Err(e) => {
                error!("Failed provisioning guard service HMAC key: {e}");
                return;
            }
        };
        let sddl = build_guard_pipe_sddl(user_sid.as_deref());
        let _etw_guard = match EtwSessionGuard::start() {
            Ok(g) => {
                info!(
                    "Windows real-time ETW session '{}' started",
                    ETW_SESSION_NAME
                );
                Some(g)
            }
            Err(e) => {
                warn!("ETW real-time session failed to start (degraded to WFP/pipe only): {e}");
                None
            }
        };

        let handler = Arc::new(GuardSvcEngine);
        let pipe_stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            if let Err(e) =
                run_guard_pipe_server_loop(GUARD_PIPE_PATH, &sddl, key, handler, pipe_stop)
            {
                error!("Guard named-pipe server exited with error: {e}");
            }
        });

        while !stop.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    unsafe extern "system" fn guard_ctrl_handler(
        dw_control: u32,
        _dw_event_type: u32,
        _lp_event_data: *mut core::ffi::c_void,
        _lp_context: *mut core::ffi::c_void,
    ) -> u32 {
        match dw_control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                let h = SCM_STATUS_HANDLE.load(Ordering::SeqCst);
                if !h.is_null() {
                    let pending = SERVICE_STATUS {
                        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                        dwCurrentState: SERVICE_STOP_PENDING,
                        dwControlsAccepted: 0,
                        dwWin32ExitCode: NO_ERROR,
                        dwServiceSpecificExitCode: 0,
                        dwCheckPoint: 1,
                        dwWaitHint: 10_000,
                    };
                    SetServiceStatus(h, &pending);
                }
                stop_flag().store(true, Ordering::SeqCst);
                let _ = execute_host_disarm_unauthenticated();
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => {
                let h = SCM_STATUS_HANDLE.load(Ordering::SeqCst);
                if !h.is_null() {
                    let st = SERVICE_STATUS {
                        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                        dwCurrentState: if stop_flag().load(Ordering::SeqCst) {
                            SERVICE_STOP_PENDING
                        } else {
                            SERVICE_RUNNING
                        },
                        dwControlsAccepted: SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                        dwWin32ExitCode: NO_ERROR,
                        dwServiceSpecificExitCode: 0,
                        dwCheckPoint: 0,
                        dwWaitHint: 0,
                    };
                    SetServiceStatus(h, &st);
                }
                NO_ERROR
            }
            _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
        }
    }

    unsafe extern "system" fn guard_service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
        let name_w = to_wide(GUARD_SERVICE_NAME);
        let handle = RegisterServiceCtrlHandlerExW(
            name_w.as_ptr(),
            Some(guard_ctrl_handler),
            std::ptr::null_mut(),
        );
        if handle.is_null() {
            return;
        }
        SCM_STATUS_HANDLE.store(handle, Ordering::SeqCst);

        let mut status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: SERVICE_START_PENDING,
            dwControlsAccepted: 0,
            dwWin32ExitCode: NO_ERROR,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 1,
            dwWaitHint: 3000,
        };
        SetServiceStatus(handle, &status);

        status.dwCurrentState = SERVICE_RUNNING;
        status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
        status.dwCheckPoint = 0;
        status.dwWaitHint = 0;
        SetServiceStatus(handle, &status);

        run_guard_runtime();

        status.dwCurrentState = SERVICE_STOP_PENDING;
        status.dwControlsAccepted = 0;
        status.dwCheckPoint = 1;
        status.dwWaitHint = 10_000;
        SetServiceStatus(handle, &status);

        let _ = execute_host_disarm_unauthenticated();

        status.dwCurrentState = SERVICE_STOPPED;
        status.dwControlsAccepted = 0;
        status.dwCheckPoint = 0;
        status.dwWaitHint = 0;
        SetServiceStatus(handle, &status);
    }

    pub fn entry() {
        let args: Vec<String> = std::env::args().collect();
        if args.iter().any(|a| a == "--console") {
            info!("Starting octopus-guard-svc in standalone console mode");
            run_guard_runtime();
            return;
        }

        let mut name_w = to_wide(GUARD_SERVICE_NAME);
        let dispatch_table: [SERVICE_TABLE_ENTRYW; 2] = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name_w.as_mut_ptr(),
                lpServiceProc: Some(guard_service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: std::ptr::null_mut(),
                lpServiceProc: None,
            },
        ];

        let ok = unsafe { StartServiceCtrlDispatcherW(dispatch_table.as_ptr()) };
        if ok == 0 {
            let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            if err == windows_sys::Win32::Foundation::ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
                eprintln!("octopus-guard-svc: not started by Win32 SCM; pass --console for foreground debug.");
            } else {
                eprintln!("octopus-guard-svc: StartServiceCtrlDispatcherW failed (Win32 error 0x{err:08X})");
                std::process::exit(1);
            }
        }
    }
}

fn main() {
    #[cfg(target_os = "windows")]
    {
        win_svc::entry();
    }
    #[cfg(not(target_os = "windows"))]
    {
        eprintln!("octopus-guard-svc is a Windows SYSTEM service binary and is not applicable on this OS.");
        std::process::exit(1);
    }
}
