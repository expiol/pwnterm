package c2ref

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// Egress defences shared by the reference adapters (Caldera REST, Sliver
// bridge):
//
//   - redirects are refused outright (CheckRedirect always errors) — a
//     redirect could move a request to another host/scheme or to metadata /
//     loopback space outside the manifest allowlist;
//   - non-loopback endpoints MUST be https; plain http is allowed only for an
//     explicitly allowlisted loopback address;
//   - the dialer is pinned: it canonicalises the dial address, requires it in
//     the manifest permissions.network allowlist, resolves DNS once, filters
//     every resolved IP and dials the vetted IP literal. This defeats DNS
//     rebinding; link-local, multicast, unspecified and cloud-metadata
//     addresses are always rejected; private addresses only work when the
//     allowlist entry is that literal IP; loopback only when the allowlisted
//     host is itself a loopback name/address;
//   - proxy environment variables are never inherited (Transport.Proxy = nil).
//
// Host-level egress policy (global /proxy lock or pinned upstream, task-pinned
// proxy profile) is enforced separately by the broker's egress guard before an
// adapter is ever spawned, because these adapters make direct HTTP calls from
// a child process that cannot be routed through the host egress gateway.
var (
	// errRedirectRefused is returned by the pinned HTTP client's CheckRedirect.
	errRedirectRefused = errors.New("c2 adapter: redirect refused")
	// errDialNotAllowed wraps dial-time allowlist / SSRF rejections.
	errDialNotAllowed = errors.New("c2 adapter: dial address not allowed")
)

// canonicalHostPort lower-cases the host and returns a canonical host:port.
func canonicalHostPort(addr string) (canonical, host, port string, err error) {
	h, p, splitErr := net.SplitHostPort(strings.TrimSpace(addr))
	if splitErr != nil {
		return "", "", "", splitErr
	}
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return "", "", "", fmt.Errorf("empty host")
	}
	if p == "" {
		return "", "", "", fmt.Errorf("empty port")
	}
	return net.JoinHostPort(h, p), h, p, nil
}

func isLoopbackHostName(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

var blockedMetadataIPs = []net.IP{
	net.ParseIP("169.254.169.254"),
	net.ParseIP("100.100.100.200"),
	net.ParseIP("fd00:ec2::254"),
}

func isMetadataHostName(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "metadata.google.internal", "metadata", "metadata.goog", "instance-data":
		return true
	}
	return false
}

// dialIPAllowed decides whether a resolved address may be dialed for host.
//   - link-local, multicast, unspecified and cloud-metadata addresses are
//     always rejected, even when written literally in the allowlist;
//   - loopback is only allowed when the allowlisted host itself is a loopback
//     name/address;
//   - private addresses are only allowed when the allowlist entry is that
//     literal IP (so a public allowlisted domain cannot rebind into RFC1918).
func dialIPAllowed(host string, ip net.IP, loopbackHost bool) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	for _, blocked := range blockedMetadataIPs {
		if blocked != nil && ip.Equal(blocked) {
			return false
		}
	}
	if isMetadataHostName(host) {
		return false
	}
	if ip.IsLoopback() {
		return loopbackHost
	}
	if ip.IsPrivate() {
		return net.ParseIP(strings.Trim(host, "[]")) != nil
	}
	return true
}

// dialAllowListed is the pinned DialContext: the dial address must be in the
// manifest permissions.network allowlist; every resolved IP must pass
// dialIPAllowed; the connection is made to the vetted IP literal.
func dialAllowListed(ctx context.Context, network, addr string, allow map[string]bool) (net.Conn, error) {
	canonical, host, port, err := canonicalHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid dial address", errDialNotAllowed)
	}
	if !allow[canonical] {
		return nil, fmt.Errorf("%w: dial address %s is not in permissions.network", errDialNotAllowed, canonical)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	loopbackHost := isLoopbackHostName(host)
	if hostIP := net.ParseIP(strings.Trim(host, "[]")); hostIP != nil {
		if !dialIPAllowed(host, hostIP, loopbackHost) {
			return nil, fmt.Errorf("%w: address %s is blocked (metadata/link-local/private/unspecified)", errDialNotAllowed, canonical)
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(hostIP.String(), port))
	}
	ips, lerr := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if lerr != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("cannot resolve %s", canonical)
	}
	allowed := 0
	var lastErr error
	for _, ip := range ips {
		if !dialIPAllowed(host, ip, loopbackHost) {
			continue
		}
		allowed++
		conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	if allowed == 0 {
		return nil, fmt.Errorf("%w: no allowed address for %s (resolved addresses are blocked or non-public)", errDialNotAllowed, canonical)
	}
	if lastErr != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("connect to %s failed", canonical)
	}
	return nil, fmt.Errorf("%w: no allowed address for %s", errDialNotAllowed, canonical)
}

// validateC2EndpointURL applies the endpoint policy: http(s) only, no embedded
// credentials or fragment, no metadata/unspecified host, https for every
// non-loopback host, and literal metadata/link-local/blocked IPs refused at
// construction time.
func validateC2EndpointURL(provider, envName string, u *url.URL) error {
	if u == nil || u.Hostname() == "" {
		return fmt.Errorf("%s: %s has no host", provider, envName)
	}
	if u.User != nil {
		return fmt.Errorf("%s: %s must not embed credentials; use an env: secret declared in permissions.secrets", provider, envName)
	}
	if u.Fragment != "" {
		return fmt.Errorf("%s: %s must not contain a fragment", provider, envName)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return fmt.Errorf("%s: %s has no host", provider, envName)
	}
	if isMetadataHostName(host) || host == "0.0.0.0" || host == "::" {
		return fmt.Errorf("%s: %s host %q is blocked (cloud metadata / unspecified address)", provider, envName, host)
	}
	// Literal metadata / link-local / unspecified addresses are refused before
	// the scheme rule so the error names the real reason.
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		if !dialIPAllowed(host, ip, isLoopbackHostName(host)) {
			return fmt.Errorf("%s: %s host %q is blocked (metadata/link-local/private address not explicitly allowlisted)", provider, envName, host)
		}
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !isLoopbackHostName(host) {
			return fmt.Errorf("%s: %s must use https for non-loopback endpoint %q (plain http is allowed only for loopback)", provider, envName, host)
		}
	default:
		return fmt.Errorf("%s: %s must be an http(s) URL", provider, envName)
	}
	return nil
}
