// mockiis is a behavioural emulation of the classic ASP.NET/IIS runtime
// compilation pipeline for the CVE-2026-142748 Docker lab.
//
// MODE=vuln     a request whose decoded path carries an injected VB.NET
//               fragment (inside a cookieless token segment) and resolves to
//               a WinSxS carrier default.aspx is "compiled": the mock
//               evaluates the two payload templates the PoC sends — marker
//               (headers + body nonce) and command execution (WScript.Shell
//               Exec) — and executes the command inside the container.
// MODE=patched  the fixed runtime rejects the crafted path (HTTP 404); the
//               injected VB is never evaluated.
//
// The server speaks raw HTTP/1.1 on purpose: net/http normalises odd request
// targets and would destroy the encoded path the vulnerability depends on.
package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var (
	mode     = envOr("MODE", "vuln")
	listen   = envOr("LISTEN", ":80")
	machine  = envOr("MACHINE", "LAB-IIS")
	reNonce  = regexp.MustCompile(`Dim n="([^"]*)"&"([^"]*)"`)
	reHdrMk  = regexp.MustCompile(`r\.Headers\("([^"]+)"\)=n&"\|"&System\.Environment\.MachineName`)
	reCmdHdr = regexp.MustCompile(`Dim c=HttpContext\.Current\.Request\.Headers\("([^"]+)"\)`)
	reOutHdr = regexp.MustCompile(`r\.Headers\("([^"]+)"\)="([^"]*)"&"([^"]*)"`)
)

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func main() {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("mockiis mode=%s listen=%s machine=%s\n", mode, listen, machine)
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go handle(c)
	}
}

func handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReaderSize(c, 64*1024)
	reqLine, err := br.ReadString('\n')
	if err != nil {
		return
	}
	parts := strings.SplitN(strings.TrimRight(reqLine, "\r\n"), " ", 3)
	if len(parts) < 2 {
		return
	}
	method, target := parts[0], parts[1]

	headers := map[string]string{}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" || line == "\n" {
			break
		}
		line = strings.TrimRight(line, "\r\n")
		if i := strings.IndexByte(line, ':'); i > 0 {
			headers[strings.ToLower(strings.TrimSpace(line[:i]))] = strings.TrimSpace(line[i+1:])
		}
	}

	// Path portion before the first '?' (the raw target carries a second '?').
	rawPath := target
	if i := strings.IndexByte(rawPath, '?'); i >= 0 {
		rawPath = rawPath[:i]
	}
	// Normalise the absolute-form target if a proxy ever sends one.
	if strings.HasPrefix(rawPath, "http://") || strings.HasPrefix(rawPath, "https://") {
		if u, uerr := url.Parse(rawPath); uerr == nil {
			rawPath = u.Path
		}
	}
	decoded, derr := url.PathUnescape(rawPath)
	if derr != nil {
		decoded = rawPath
	}

	if mode == "patched" {
		writeResp(c, 404, "Not Found", nil, "<html><body>404 - Not Found</body></html>")
		return
	}

	if method != "GET" || !strings.Contains(decoded, "Shared Sub New") {
		if rawPath == "/" || rawPath == "/default.aspx" {
			writeResp(c, 200, "OK", nil, "<html><body>IIS Windows Server</body></html>")
			return
		}
		writeResp(c, 404, "Not Found", nil, "<html><body>404 - Not Found</body></html>")
		return
	}

	// A real compile also needs the path to resolve to a carrier page.
	lower := strings.ToLower(decoded)
	hasCarrier := strings.Contains(lower, "/windows/winsxs/") &&
		(strings.Contains(lower, "default.aspx"))
	if !hasCarrier && !strings.Contains(lower, "v.aspx") {
		writeResp(c, 404, "Not Found", nil, "<html><body>404 - Not Found</body></html>")
		return
	}
	// Traversal tail is required for the physical path to resolve.
	if !strings.Contains(decoded, "/..") {
		writeResp(c, 404, "Not Found", nil, "<html><body>404 - Not Found</body></html>")
		return
	}

	vb := normaliseVB(decoded)
	respHdrs := map[string]string{}

	// Command execution payload: WScript.Shell.Exec + ReadAll.
	if m := reCmdHdr.FindStringSubmatch(vb); m != nil {
		cmdHdr := m[1]
		om := reOutHdr.FindStringSubmatch(vb)
		if om == nil {
			writeResp(c, 500, "Internal Server Error", nil, "compile error")
			return
		}
		outHdr := om[1]
		nonce := om[2] + om[3]
		respHdrs[outHdr] = nonce
		cmd := ""
		if v, ok := headers[strings.ToLower(cmdHdr)]; ok {
			cmd = v
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, _ := exec.CommandContext(ctx, "sh", "-c", cmd).CombinedOutput()
		writeResp(c, 200, "OK", respHdrs, string(out))
		return
	}

	// Marker payload: split nonce, header = nonce|machine, body = nonce.
	if nm := reNonce.FindStringSubmatch(vb); nm != nil {
		nonce := nm[1] + nm[2]
		if hm := reHdrMk.FindStringSubmatch(vb); hm != nil {
			respHdrs[hm[1]] = nonce + "|" + machine
		}
		writeResp(c, 200, "OK", respHdrs, nonce)
		return
	}

	writeResp(c, 500, "Internal Server Error", nil, "compile error")
}

// normaliseVB maps every supported quote delimiter and line separator variant
// back to ASCII so the payload templates can be matched.
func normaliseVB(s string) string {
	r := strings.NewReplacer(
		"\u201C", `"`, // left double quotation mark
		"\u201D", `"`, // right double quotation mark
		"\uFF02", `"`, // fullwidth quotation mark
		"\u2028", "\n", // line separator
		"\u2029", "\n", // paragraph separator
	)
	return r.Replace(s)
}

func writeResp(c net.Conn, code int, reason string, hdrs map[string]string, body string) {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", code, reason)
	b.WriteString("Server: Microsoft-IIS/10.0\r\n")
	b.WriteString("X-AspNet-Version: 4.0.30319\r\n")
	b.WriteString("Content-Type: text/html; charset=utf-8\r\n")
	for k, v := range hdrs {
		fmt.Fprintf(&b, "%s: %s\r\n", k, v)
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	b.WriteString("Connection: close\r\n\r\n")
	b.WriteString(body)
	io.WriteString(c, b.String())
}
