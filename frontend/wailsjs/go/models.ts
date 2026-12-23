export namespace app {
	
	export class AppInfo {
	    version: string;
	    data_path: string;
	    platform: string;
	    initial_view?: string;
	
	    static createFrom(source: any = {}) {
	        return new AppInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.version = source["version"];
	        this.data_path = source["data_path"];
	        this.platform = source["platform"];
	        this.initial_view = source["initial_view"];
	    }
	}
	export class CrashRecoveryReport {
	    checked: boolean;
	    detected: boolean;
	    auto_recovered: boolean;
	    resolved: boolean;
	    needs_admin: boolean;
	    service_conflict: boolean;
	    config_path?: string;
	    detail?: string;
	    error?: string;
	    // Go type: time
	    checked_at?: any;
	
	    static createFrom(source: any = {}) {
	        return new CrashRecoveryReport(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.checked = source["checked"];
	        this.detected = source["detected"];
	        this.auto_recovered = source["auto_recovered"];
	        this.resolved = source["resolved"];
	        this.needs_admin = source["needs_admin"];
	        this.service_conflict = source["service_conflict"];
	        this.config_path = source["config_path"];
	        this.detail = source["detail"];
	        this.error = source["error"];
	        this.checked_at = this.convertValues(source["checked_at"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class L3InstallRequest {
	    source: string;
	    local_path: string;
	    proxy_id: string;
	    auto_elevate: boolean;
	
	    static createFrom(source: any = {}) {
	        return new L3InstallRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.source = source["source"];
	        this.local_path = source["local_path"];
	        this.proxy_id = source["proxy_id"];
	        this.auto_elevate = source["auto_elevate"];
	    }
	}
	export class L3InstallResponse {
	    result?: l3.InstallResult;
	    auto_detected_path?: string;
	    restarting_as_admin: boolean;
	    elevate_error?: string;
	
	    static createFrom(source: any = {}) {
	        return new L3InstallResponse(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.result = this.convertValues(source["result"], l3.InstallResult);
	        this.auto_detected_path = source["auto_detected_path"];
	        this.restarting_as_admin = source["restarting_as_admin"];
	        this.elevate_error = source["elevate_error"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ProbeRequest {
	    app_id: string;
	    command: string[];
	    duration_sec: number;
	    poll_ms: number;
	    include_loopback_bypass: boolean;
	    manual_stop: boolean;
	    injection_mode: string;
	    extra_args: string[];
	
	    static createFrom(source: any = {}) {
	        return new ProbeRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.app_id = source["app_id"];
	        this.command = source["command"];
	        this.duration_sec = source["duration_sec"];
	        this.poll_ms = source["poll_ms"];
	        this.include_loopback_bypass = source["include_loopback_bypass"];
	        this.manual_stop = source["manual_stop"];
	        this.injection_mode = source["injection_mode"];
	        this.extra_args = source["extra_args"];
	    }
	}
	export class RunningSession {
	    id: string;
	    app_id: string;
	    app_name: string;
	    exe_path: string;
	    mode: string;
	    proxy_name: string;
	    proxy_display: string;
	    root_pid: number;
	    l3_pid?: number;
	    rule_only?: boolean;
	    // Go type: time
	    started_at: any;
	    // Go type: time
	    exited_at?: any;
	    running: boolean;
	
	    static createFrom(source: any = {}) {
	        return new RunningSession(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.app_id = source["app_id"];
	        this.app_name = source["app_name"];
	        this.exe_path = source["exe_path"];
	        this.mode = source["mode"];
	        this.proxy_name = source["proxy_name"];
	        this.proxy_display = source["proxy_display"];
	        this.root_pid = source["root_pid"];
	        this.l3_pid = source["l3_pid"];
	        this.rule_only = source["rule_only"];
	        this.started_at = this.convertValues(source["started_at"], null);
	        this.exited_at = this.convertValues(source["exited_at"], null);
	        this.running = source["running"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace l3 {
	
	export class ActiveRuleSummary {
	    app_id: string;
	    app_name: string;
	    app_names: string[];
	    proxy_display: string;
	
	    static createFrom(source: any = {}) {
	        return new ActiveRuleSummary(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.app_id = source["app_id"];
	        this.app_name = source["app_name"];
	        this.app_names = source["app_names"];
	        this.proxy_display = source["proxy_display"];
	    }
	}
	export class InstallResult {
	    version?: string;
	    installer_path?: string;
	    sha256?: string;
	    exit_code: number;
	    elevated_needed: boolean;
	    detail?: string;
	
	    static createFrom(source: any = {}) {
	        return new InstallResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.version = source["version"];
	        this.installer_path = source["installer_path"];
	        this.sha256 = source["sha256"];
	        this.exit_code = source["exit_code"];
	        this.elevated_needed = source["elevated_needed"];
	        this.detail = source["detail"];
	    }
	}
	export class InstallState {
	    is_admin: boolean;
	    proxifyre_installed: boolean;
	    proxifyre_version?: string;
	    driver_installed: boolean;
	    driver_package_present: boolean;
	    driver_version?: string;
	    driver_store_infs?: string[];
	    can_uninstall: boolean;
	    busy: boolean;
	
	    static createFrom(source: any = {}) {
	        return new InstallState(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.is_admin = source["is_admin"];
	        this.proxifyre_installed = source["proxifyre_installed"];
	        this.proxifyre_version = source["proxifyre_version"];
	        this.driver_installed = source["driver_installed"];
	        this.driver_package_present = source["driver_package_present"];
	        this.driver_version = source["driver_version"];
	        this.driver_store_infs = source["driver_store_infs"];
	        this.can_uninstall = source["can_uninstall"];
	        this.busy = source["busy"];
	    }
	}
	export class PreflightReport {
	    backend: string;
	    is_admin: boolean;
	    exe_path: string;
	    exe_found: boolean;
	    driver_installed: boolean;
	    driver_running: boolean;
	    driver_detail: string;
	    service_conflict: boolean;
	    config_path: string;
	    has_orphan_backup: boolean;
	    ready: boolean;
	    issues: string[];
	
	    static createFrom(source: any = {}) {
	        return new PreflightReport(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.backend = source["backend"];
	        this.is_admin = source["is_admin"];
	        this.exe_path = source["exe_path"];
	        this.exe_found = source["exe_found"];
	        this.driver_installed = source["driver_installed"];
	        this.driver_running = source["driver_running"];
	        this.driver_detail = source["driver_detail"];
	        this.service_conflict = source["service_conflict"];
	        this.config_path = source["config_path"];
	        this.has_orphan_backup = source["has_orphan_backup"];
	        this.ready = source["ready"];
	        this.issues = source["issues"];
	    }
	}
	export class Status {
	    backend: string;
	    running: boolean;
	    pid: number;
	    exe_path: string;
	    config_path: string;
	    backup_active: boolean;
	    active_rules: ActiveRuleSummary[];
	    // Go type: time
	    started_at?: any;
	    last_error?: string;
	
	    static createFrom(source: any = {}) {
	        return new Status(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.backend = source["backend"];
	        this.running = source["running"];
	        this.pid = source["pid"];
	        this.exe_path = source["exe_path"];
	        this.config_path = source["config_path"];
	        this.backup_active = source["backup_active"];
	        this.active_rules = this.convertValues(source["active_rules"], ActiveRuleSummary);
	        this.started_at = this.convertValues(source["started_at"], null);
	        this.last_error = source["last_error"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class UninstallResult {
	    proxifyre_removed: boolean;
	    driver_removed: boolean;
	    service_stopped: boolean;
	    detail?: string;
	
	    static createFrom(source: any = {}) {
	        return new UninstallResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.proxifyre_removed = source["proxifyre_removed"];
	        this.driver_removed = source["driver_removed"];
	        this.service_stopped = source["service_stopped"];
	        this.detail = source["detail"];
	    }
	}

}

export namespace nettable {
	
	export class TCPEntry {
	    protocol: string;
	    state: number;
	    local_addr: string;
	    local_port: number;
	    remote_addr: string;
	    remote_port: number;
	    pid: number;
	    image: string;
	
	    static createFrom(source: any = {}) {
	        return new TCPEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.protocol = source["protocol"];
	        this.state = source["state"];
	        this.local_addr = source["local_addr"];
	        this.local_port = source["local_port"];
	        this.remote_addr = source["remote_addr"];
	        this.remote_port = source["remote_port"];
	        this.pid = source["pid"];
	        this.image = source["image"];
	    }
	}
	export class UDPEntry {
	    protocol: string;
	    local_addr: string;
	    local_port: number;
	    pid: number;
	    image: string;
	
	    static createFrom(source: any = {}) {
	        return new UDPEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.protocol = source["protocol"];
	        this.local_addr = source["local_addr"];
	        this.local_port = source["local_port"];
	        this.pid = source["pid"];
	        this.image = source["image"];
	    }
	}

}

export namespace probe {
	
	export class Endpoint {
	    host: string;
	    port: number;
	
	    static createFrom(source: any = {}) {
	        return new Endpoint(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.host = source["host"];
	        this.port = source["port"];
	    }
	}
	export class Hit {
	    method: string;
	    target_host: string;
	    target_port: number;
	    client_port: number;
	    timestamp: number;
	
	    static createFrom(source: any = {}) {
	        return new Hit(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.method = source["method"];
	        this.target_host = source["target_host"];
	        this.target_port = source["target_port"];
	        this.client_port = source["client_port"];
	        this.timestamp = source["timestamp"];
	    }
	}
	export class ProbeStep {
	    stage: string;
	    label: string;
	    added_arg?: string;
	    verdict: string;
	    proxy_mechanism: string;
	    probe_hits: number;
	    system_proxy_count: number;
	    bypass_tcp_count: number;
	    udp_socket_count: number;
	
	    static createFrom(source: any = {}) {
	        return new ProbeStep(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.stage = source["stage"];
	        this.label = source["label"];
	        this.added_arg = source["added_arg"];
	        this.verdict = source["verdict"];
	        this.proxy_mechanism = source["proxy_mechanism"];
	        this.probe_hits = source["probe_hits"];
	        this.system_proxy_count = source["system_proxy_count"];
	        this.bypass_tcp_count = source["bypass_tcp_count"];
	        this.udp_socket_count = source["udp_socket_count"];
	    }
	}
	export class Recommendation {
	    mode: string;
	    summary: string;
	    auto_injected_env: string[];
	    recommended_args: string[];
	    required_proxy_protocol?: string;
	    requires_udp: boolean;
	    suggest_l3_dir_whitelist: boolean;
	    also_supports_system?: boolean;
	    notes: string[];
	
	    static createFrom(source: any = {}) {
	        return new Recommendation(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.mode = source["mode"];
	        this.summary = source["summary"];
	        this.auto_injected_env = source["auto_injected_env"];
	        this.recommended_args = source["recommended_args"];
	        this.required_proxy_protocol = source["required_proxy_protocol"];
	        this.requires_udp = source["requires_udp"];
	        this.suggest_l3_dir_whitelist = source["suggest_l3_dir_whitelist"];
	        this.also_supports_system = source["also_supports_system"];
	        this.notes = source["notes"];
	    }
	}
	export class SystemProxyStatus {
	    enabled: boolean;
	    raw_server: string;
	    endpoints: Endpoint[];
	
	    static createFrom(source: any = {}) {
	        return new SystemProxyStatus(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.enabled = source["enabled"];
	        this.raw_server = source["raw_server"];
	        this.endpoints = this.convertValues(source["endpoints"], Endpoint);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Report {
	    verdict: string;
	    recommended_level: string;
	    proxy_mechanism: string;
	    injection_mode: string;
	    probe_hits: number;
	    probe_hit_details: Hit[];
	    proxied_tcp: nettable.TCPEntry[];
	    system_proxy_tcp: nettable.TCPEntry[];
	    bypass_tcp: nettable.TCPEntry[];
	    udp_sockets: nettable.UDPEntry[];
	    has_udp_activity: boolean;
	    bypass_pids: number[];
	    root_pid: number;
	    probe_port: number;
	    job_pids: number[];
	    job_pids_seen: number[];
	    command: string[];
	    system_proxy: SystemProxyStatus;
	    steps: ProbeStep[];
	    recommendation: Recommendation;
	
	    static createFrom(source: any = {}) {
	        return new Report(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.verdict = source["verdict"];
	        this.recommended_level = source["recommended_level"];
	        this.proxy_mechanism = source["proxy_mechanism"];
	        this.injection_mode = source["injection_mode"];
	        this.probe_hits = source["probe_hits"];
	        this.probe_hit_details = this.convertValues(source["probe_hit_details"], Hit);
	        this.proxied_tcp = this.convertValues(source["proxied_tcp"], nettable.TCPEntry);
	        this.system_proxy_tcp = this.convertValues(source["system_proxy_tcp"], nettable.TCPEntry);
	        this.bypass_tcp = this.convertValues(source["bypass_tcp"], nettable.TCPEntry);
	        this.udp_sockets = this.convertValues(source["udp_sockets"], nettable.UDPEntry);
	        this.has_udp_activity = source["has_udp_activity"];
	        this.bypass_pids = source["bypass_pids"];
	        this.root_pid = source["root_pid"];
	        this.probe_port = source["probe_port"];
	        this.job_pids = source["job_pids"];
	        this.job_pids_seen = source["job_pids_seen"];
	        this.command = source["command"];
	        this.system_proxy = this.convertValues(source["system_proxy"], SystemProxyStatus);
	        this.steps = this.convertValues(source["steps"], ProbeStep);
	        this.recommendation = this.convertValues(source["recommendation"], Recommendation);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace profile {
	
	export class AppPreset {
	    id: string;
	    name: string;
	    category: string;
	    description: string;
	    default_name: string;
	    exe_placeholder: string;
	    mode: string;
	    args?: string[];
	    no_proxy?: string;
	    extra_env?: Record<string, string>;
	    l3_dir_hint?: string;
	
	    static createFrom(source: any = {}) {
	        return new AppPreset(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.category = source["category"];
	        this.description = source["description"];
	        this.default_name = source["default_name"];
	        this.exe_placeholder = source["exe_placeholder"];
	        this.mode = source["mode"];
	        this.args = source["args"];
	        this.no_proxy = source["no_proxy"];
	        this.extra_env = source["extra_env"];
	        this.l3_dir_hint = source["l3_dir_hint"];
	    }
	}
	export class AppProfile {
	    id: string;
	    name: string;
	    exe_path: string;
	    args?: string[];
	    work_dir?: string;
	    proxy_id?: string;
	    mode: string;
	    no_proxy?: string;
	    extra_env?: Record<string, string>;
	    l3_dir_whitelist?: string[];
	    last_verdict?: string;
	    last_mechanism?: string;
	    // Go type: time
	    updated_at: any;
	
	    static createFrom(source: any = {}) {
	        return new AppProfile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.exe_path = source["exe_path"];
	        this.args = source["args"];
	        this.work_dir = source["work_dir"];
	        this.proxy_id = source["proxy_id"];
	        this.mode = source["mode"];
	        this.no_proxy = source["no_proxy"];
	        this.extra_env = source["extra_env"];
	        this.l3_dir_whitelist = source["l3_dir_whitelist"];
	        this.last_verdict = source["last_verdict"];
	        this.last_mechanism = source["last_mechanism"];
	        this.updated_at = this.convertValues(source["updated_at"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class L3Settings {
	    backend?: string;
	    proxifyre_path?: string;
	    bypass_lan?: boolean;
	    log_level?: string;
	
	    static createFrom(source: any = {}) {
	        return new L3Settings(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.backend = source["backend"];
	        this.proxifyre_path = source["proxifyre_path"];
	        this.bypass_lan = source["bypass_lan"];
	        this.log_level = source["log_level"];
	    }
	}
	export class ProbeHistoryEntry {
	    id: string;
	    app_id?: string;
	    command: string[];
	    verdict: string;
	    recommended_level: string;
	    probe_hits: number;
	    bypass_tcp_count: number;
	    udp_socket_count: number;
	    bypass_pids: number[];
	    // Go type: time
	    timestamp: any;
	
	    static createFrom(source: any = {}) {
	        return new ProbeHistoryEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.app_id = source["app_id"];
	        this.command = source["command"];
	        this.verdict = source["verdict"];
	        this.recommended_level = source["recommended_level"];
	        this.probe_hits = source["probe_hits"];
	        this.bypass_tcp_count = source["bypass_tcp_count"];
	        this.udp_socket_count = source["udp_socket_count"];
	        this.bypass_pids = source["bypass_pids"];
	        this.timestamp = this.convertValues(source["timestamp"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ProxyProfile {
	    id: string;
	    name: string;
	    protocol: string;
	    host: string;
	    port: number;
	    username?: string;
	    password?: string;
	    udp_supported?: boolean;
	    // Go type: time
	    updated_at: any;
	
	    static createFrom(source: any = {}) {
	        return new ProxyProfile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.protocol = source["protocol"];
	        this.host = source["host"];
	        this.port = source["port"];
	        this.username = source["username"];
	        this.password = source["password"];
	        this.udp_supported = source["udp_supported"];
	        this.updated_at = this.convertValues(source["updated_at"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace socksprobe {
	
	export class Result {
	    tcp_ok: boolean;
	    auth_method: string;
	    udp_associate: boolean;
	    relay_addr: string;
	    reply_code: number;
	    latency_ms: number;
	    detail: string;
	
	    static createFrom(source: any = {}) {
	        return new Result(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.tcp_ok = source["tcp_ok"];
	        this.auth_method = source["auth_method"];
	        this.udp_associate = source["udp_associate"];
	        this.relay_addr = source["relay_addr"];
	        this.reply_code = source["reply_code"];
	        this.latency_ms = source["latency_ms"];
	        this.detail = source["detail"];
	    }
	}

}

