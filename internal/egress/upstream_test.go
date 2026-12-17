package egress

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

// startFakeSOCKS5 starts a minimal SOCKS5 server supporting optional RFC 1929
// username/password auth and ATYP=0x03 domain routing mapped to targetAddr.
func startFakeSOCKS5(t *testing.T, listenAddr, wantUser, wantPass, targetAddr string, seenDomain *atomic.Value) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		t.Fatalf("listen fake socks5: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if wantUser != "" {
					_, _ = conn.Write([]byte{0x05, 0x02})
					ah := make([]byte, 2)
					if _, err := io.ReadFull(conn, ah); err != nil {
						return
					}
					uBuf := make([]byte, int(ah[1]))
					if _, err := io.ReadFull(conn, uBuf); err != nil {
						return
					}
					pl := make([]byte, 1)
					if _, err := io.ReadFull(conn, pl); err != nil {
						return
					}
					pBuf := make([]byte, int(pl[0]))
					if _, err := io.ReadFull(conn, pBuf); err != nil {
						return
					}
					if string(uBuf) != wantUser || string(pBuf) != wantPass {
						_, _ = conn.Write([]byte{0x01, 0x01})
						return
					}
					_, _ = conn.Write([]byte{0x01, 0x00})
				} else {
					_, _ = conn.Write([]byte{0x05, 0x00})
				}

				// Optional CONNECT request (health probe closes right after auth).
				reqHdr := make([]byte, 4)
				if _, err := io.ReadFull(conn, reqHdr); err != nil {
					return
				}
				var host string
				switch reqHdr[3] {
				case 0x01:
					ipb := make([]byte, 4)
					_, _ = io.ReadFull(conn, ipb)
					host = net.IP(ipb).String()
				case 0x03:
					lb := make([]byte, 1)
					_, _ = io.ReadFull(conn, lb)
					db := make([]byte, int(lb[0]))
					_, _ = io.ReadFull(conn, db)
					host = string(db)
				}
				pb := make([]byte, 2)
				_, _ = io.ReadFull(conn, pb)
				port := binary.BigEndian.Uint16(pb)
				if seenDomain != nil {
					seenDomain.Store(fmt.Sprintf("%s:%d", host, port))
				}

				dest := targetAddr
				if dest == "" {
					dest = fmt.Sprintf("%s:%d", host, port)
				}
				up, derr := net.DialTimeout("tcp", dest, 3*time.Second)
				if derr != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, conn); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln
}

func TestUpstreamSOCKS5RemoteDNSAndZeroDirectLeak(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "PROXIED_OK:"+r.Host)
	}))
	defer target.Close()
	targetHostPort := strings.TrimPrefix(target.URL, "http://")

	var seenDomain atomic.Value
	socksLn := startFakeSOCKS5(t, "127.0.0.1:0", "redop", "s3cr3t", targetHostPort, &seenDomain)
	defer socksLn.Close()

	var localDNSLeaked atomic.Bool
	gw, err := New(context.Background(), Config{
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			return "tsk_proxy", platform.ScopePolicy{Include: []string{"virtual-target.example"}}, true, nil
		},
		LookupIP: func(context.Context, string) ([]net.IP, error) {
			localDNSLeaked.Store(true)
			return nil, fmt.Errorf("local DNS should never be called when upstream proxy is pinned")
		},
	})
	if err != nil {
		t.Fatalf("New gateway: %v", err)
	}
	defer gw.Close()

	rawProxyURL := fmt.Sprintf("socks5://redop:s3cr3t@%s", socksLn.Addr().String())
	st, err := gw.SetUpstream(context.Background(), UpstreamConfig{URL: rawProxyURL}, false)
	if err != nil {
		t.Fatalf("SetUpstream: %v", err)
	}
	if strings.Contains(st.URL, "s3cr3t") {
		t.Fatalf("password leaked in UpstreamStatus.URL: %q", st.URL)
	}

	proxyParsed, _ := url.Parse(gw.HTTPProxyURL())
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyParsed)},
	}
	resp, err := client.Get("http://virtual-target.example/check")
	if err != nil {
		t.Fatalf("proxied GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "PROXIED_OK:virtual-target.example") {
		t.Fatalf("unexpected proxied response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if localDNSLeaked.Load() {
		t.Fatal("host LookupIP was called while upstream proxy was pinned (DNS leak!)")
	}
	if got, _ := seenDomain.Load().(string); got != "virtual-target.example:80" {
		t.Fatalf("SOCKS5 proxy saw %q, want remote domain virtual-target.example:80", got)
	}
}

func TestUpstreamHTTPConnectProxy(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "HTTP_CONNECT_TUNNEL_OK")
	}))
	defer target.Close()
	targetHostPort := strings.TrimPrefix(target.URL, "http://")

	connectLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen connect proxy: %v", err)
	}
	defer connectLn.Close()
	go func() {
		for {
			c, err := connectLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				up, err := net.Dial("tcp", targetHostPort)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()

	gw, err := New(context.Background(), Config{
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			return "tsk_http_px", platform.ScopePolicy{Include: []string{"app.corp.test"}}, true, nil
		},
	})
	if err != nil {
		t.Fatalf("New gateway: %v", err)
	}
	defer gw.Close()

	if _, err := gw.SetUpstream(context.Background(), UpstreamConfig{
		URL: "http://" + connectLn.Addr().String(),
	}, false); err != nil {
		t.Fatalf("SetUpstream HTTP: %v", err)
	}

	conn, _, err := gw.DialScoped(context.Background(), "http://app.corp.test/", "app.corp.test:80")
	if err != nil {
		t.Fatalf("DialScoped via HTTP CONNECT proxy: %v", err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: app.corp.test\r\nConnection: close\r\n\r\n")
	raw, _ := io.ReadAll(conn)
	if !strings.Contains(string(raw), "HTTP_CONNECT_TUNNEL_OK") {
		t.Fatalf("unexpected tunnel payload: %q", string(raw))
	}
}

func TestUpstreamDisconnectTripsFailClosedKillSwitchAndReconnects(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "SHOULD_NEVER_LEAK_DIRECT")
	}))
	defer target.Close()
	targetHostPort := strings.TrimPrefix(target.URL, "http://")

	socksLn := startFakeSOCKS5(t, "127.0.0.1:0", "", "", targetHostPort, nil)
	proxyAddr := socksLn.Addr().String()

	disconnectedCh := make(chan UpstreamStatus, 1)
	gw, err := New(context.Background(), Config{
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			return "tsk_ks", platform.ScopePolicy{
				Include:         []string{"127.0.0.1"},
				AllowPrivateIPs: true,
			}, true, nil
		},
		OnProxyDisconnect: func(st UpstreamStatus) {
			select {
			case disconnectedCh <- st:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("New gateway: %v", err)
	}
	defer gw.Close()

	if _, err := gw.SetUpstream(context.Background(), UpstreamConfig{
		URL:           "socks5://" + proxyAddr,
		IncludeLLM:    true,
		ProbeInterval: 60 * time.Millisecond,
	}, false); err != nil {
		t.Fatalf("SetUpstream: %v", err)
	}

	// Shut down the upstream proxy to simulate a dropped SSH/VPN tunnel.
	_ = socksLn.Close()

	select {
	case st := <-disconnectedCh:
		if !st.Locked {
			t.Fatalf("disconnect callback status not locked: %+v", st)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OnProxyDisconnect did not fire within 2s after proxy closed")
	}

	// Fail-closed check: both target egress AND LLM upstream-only dial MUST be
	// blocked by ErrProxyKillSwitch — zero fallback to direct 127.0.0.1 target!
	if _, _, err := gw.DialScoped(context.Background(), target.URL, targetHostPort); !errors.Is(err, ErrProxyKillSwitch) {
		t.Fatalf("DialScoped after disconnect = %v, want ErrProxyKillSwitch", err)
	}
	if _, err := gw.DialUpstreamOnly(context.Background(), "tcp", targetHostPort); !errors.Is(err, ErrProxyKillSwitch) {
		t.Fatalf("DialUpstreamOnly after disconnect = %v, want ErrProxyKillSwitch", err)
	}

	// Reconnect while proxy is still down must fail and stay LOCKED.
	if _, err := gw.ReconnectUpstream(context.Background()); err == nil || !gw.UpstreamStatus().Locked {
		t.Fatalf("ReconnectUpstream while proxy down should fail and remain locked")
	}

	// Bring proxy back on the exact same address and reconnect.
	socksLn2 := startFakeSOCKS5(t, proxyAddr, "", "", targetHostPort, nil)
	defer socksLn2.Close()

	st, err := gw.ReconnectUpstream(context.Background())
	if err != nil || st.Locked {
		t.Fatalf("ReconnectUpstream after proxy restored: st=%+v err=%v", st, err)
	}
	conn, _, err := gw.DialScoped(context.Background(), target.URL, targetHostPort)
	if err != nil {
		t.Fatalf("DialScoped after ReconnectUpstream failed: %v", err)
	}
	_ = conn.Close()
}
