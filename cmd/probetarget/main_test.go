package main

import "testing"

func TestInferModeFromFileName(t *testing.T) {
	cases := map[string]string{
		"target-env-proxy.exe":          modeEnv,
		"target-arg-proxy.exe":          modeArg,
		"target-sysproxy.exe":           modeSysProxy,
		"target-direct-bypass.exe":      modeDirect,
		"target-mixed-child.exe":        modeMixed,
		"C:\\bin\\TARGET-ARG-PROXY.EXE": modeArg,
		"unknown.exe":                   modeEnv,
		"":                              modeEnv,
	}
	for name, want := range cases {
		if got := inferMode(name, ""); got != want {
			t.Fatalf("inferMode(%q, empty) = %q, want %q", name, got, want)
		}
	}
}

func TestInferModeExplicitWins(t *testing.T) {
	if got := inferMode("target-env-proxy.exe", "sysproxy"); got != modeSysProxy {
		t.Fatalf("explicit mode ignored: %q", got)
	}
	if got := inferMode("target-mixed-child.exe", "direct-tcp"); got != modeDirect {
		t.Fatalf("direct-tcp alias = %q", got)
	}
	if got := inferMode("target-env-proxy.exe", "bogus"); got != modeEnv {
		t.Fatalf("unknown explicit mode must fall back to file name: %q", got)
	}
}

func TestSplitProxyServerArg(t *testing.T) {
	proxy, rest := splitProxyServerArg([]string{"-mode=arg", "--proxy-server=http://127.0.0.1:1080", "-hold=1s"})
	if proxy != "http://127.0.0.1:1080" {
		t.Fatalf("proxy = %q", proxy)
	}
	if len(rest) != 2 || rest[0] != "-mode=arg" || rest[1] != "-hold=1s" {
		t.Fatalf("rest = %v", rest)
	}

	proxy, rest = splitProxyServerArg([]string{"--proxy-server", "http://127.0.0.1:2", "-url=http://x/"})
	if proxy != "http://127.0.0.1:2" {
		t.Fatalf("space separated proxy = %q", proxy)
	}
	if len(rest) != 1 || rest[0] != "-url=http://x/" {
		t.Fatalf("rest = %v", rest)
	}

	proxy, rest = splitProxyServerArg([]string{"-mode=env"})
	if proxy != "" || len(rest) != 1 {
		t.Fatalf("no proxy arg: %q %v", proxy, rest)
	}

	// A dangling --proxy-server must not swallow the next flag.
	proxy, rest = splitProxyServerArg([]string{"--proxy-server"})
	if proxy != "" || len(rest) != 1 || rest[0] != "--proxy-server" {
		t.Fatalf("dangling: %q %v", proxy, rest)
	}
}

func TestNormalizeProxy(t *testing.T) {
	if got := normalizeProxy("127.0.0.1:7897"); got != "http://127.0.0.1:7897" {
		t.Fatalf("got %q", got)
	}
	if got := normalizeProxy("socks5://127.0.0.1:1080"); got != "socks5://127.0.0.1:1080" {
		t.Fatalf("got %q", got)
	}
	if got := normalizeProxy(""); got != "" {
		t.Fatalf("got %q", got)
	}
}
