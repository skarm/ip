package ip

import (
	"net/netip"
	"slices"
	"strconv"
)

// ProxyMode controls when proxy headers are trusted.
type ProxyMode uint8

const (
	// ProxiesDenied ignores all proxy headers and uses only the immediate
	// transport peer.
	ProxiesDenied ProxyMode = iota
	// ProxiesAllowedList trusts configured proxy headers only when the immediate
	// transport peer belongs to the trusted proxy allow-list.
	ProxiesAllowedList
	// ProxiesAllowedAll trusts proxy headers from any source.
	//
	// This mode is unsafe for internet-facing services unless an upstream
	// component sanitizes and rewrites forwarding headers.
	ProxiesAllowedAll
)

// String returns the Go-style symbolic name of m.
func (m ProxyMode) String() string {
	switch m {
	case ProxiesDenied:
		return "ProxiesDenied"
	case ProxiesAllowedList:
		return "ProxiesAllowedList"
	case ProxiesAllowedAll:
		return "ProxiesAllowedAll"
	default:
		return "ProxyMode(" + strconv.FormatUint(uint64(m), 10) + ")"
	}
}

// ProxyMode returns the configured trust policy for transport adapters.
func (e *Extractor) ProxyMode() ProxyMode {
	return e.proxyMode
}

func (e *Extractor) clientFromProxyChain(header string, nodes []netip.Addr, remoteAddr netip.Addr) (Result, bool, error) {
	if len(nodes) == 0 {
		return Result{}, false, nil
	}

	if e.proxyMode == ProxiesAllowedAll {
		for _, addr := range nodes {
			if addr.IsValid() {
				return Result{Addr: addr, Source: SourceProxyHeader, Header: header, Reason: ReasonSelectedHeader}, true, nil
			}
		}

		return Result{}, false, nil
	}

	// The caller verified the immediate transport peer before this method.
	trustedHops := 1

	for _, node := range slices.Backward(nodes) {
		if !node.IsValid() {
			return Result{
				Addr:        remoteAddr,
				Source:      SourceRemoteAddr,
				Header:      header,
				TrustedHops: trustedHops,
				Reason:      ReasonUnverifiableChain,
			}, true, nil
		}

		if !e.isTrusted(node) {
			return Result{
				Addr:        node,
				Source:      SourceProxyHeader,
				Header:      header,
				TrustedHops: trustedHops,
				Reason:      ReasonSelectedHeader,
			}, true, nil
		}

		trustedHops++
	}

	return Result{
		Addr:        remoteAddr,
		Source:      SourceRemoteAddr,
		Header:      header,
		TrustedHops: trustedHops,
		Reason:      ReasonNoUntrustedHop,
	}, true, nil
}

func (e *Extractor) isTrusted(addr netip.Addr) bool {
	addr = normalizeAddr(addr)
	if _, ok := e.trustedProxyAddrs[addr]; ok {
		return true
	}

	if len(e.trustedProxyPrefixes) <= 8 {
		return slices.ContainsFunc(e.trustedProxyPrefixes, func(proxy netip.Prefix) bool {
			return proxy.Contains(addr)
		})
	}

	_, found := slices.BinarySearchFunc(e.trustedProxyPrefixes, addr, func(proxy netip.Prefix, target netip.Addr) int {
		if proxy.Contains(target) {
			return 0
		}

		return proxy.Addr().Compare(target)
	})

	return found
}

func (e *Extractor) trustedProxyCount() int {
	return len(e.trustedProxyAddrs) + len(e.trustedProxyPrefixes)
}

func (e *Extractor) hasProxyHeaders(headers map[string][]string) bool {
	for i, name := range e.headers {
		if len(headers[name]) > 0 {
			return true
		}

		canonical := e.headerCanonical[i]

		if canonical != name && len(headers[canonical]) > 0 {
			return true
		}
	}

	for key, values := range headers {
		if len(values) == 0 {
			continue
		}

		if _, ok := e.indexForHeaderKey(key); ok {
			return true
		}
	}

	return false
}
