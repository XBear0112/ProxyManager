export namespace app {
	
	export class AppInfo {
	    version: string;
	    data_path: string;
	    platform: string;
	
	    static createFrom(source: any = {}) {
	        return new AppInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.version = source["version"];
	        this.data_path = source["data_path"];
	        this.platform = source["platform"];
	    }
	}
	export class ProbeRequest {
	    app_id: string;
	    command: string[];
	    duration_sec: number;
	    poll_ms: number;
	    include_loopback_bypass: boolean;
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
	        this.injection_mode = source["injection_mode"];
	        this.extra_args = source["extra_args"];
	    }
	}
	export class RunningSession {
	    id: string;
	    app_id: string;
	    app_name: string;
	    exe_path: string;
	    proxy_name: string;
	    proxy_display: string;
	    root_pid: number;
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
	        this.proxy_name = source["proxy_name"];
	        this.proxy_display = source["proxy_display"];
	        this.root_pid = source["root_pid"];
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

