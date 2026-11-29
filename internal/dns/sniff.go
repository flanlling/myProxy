package dns

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"time"
)

// QueryInfo holds the parsed question from a DNS query packet.
type QueryInfo struct {
	ID      uint16
	Domain  string
	QType   uint16
	QClass  uint16
	QEndOff int
}

// ParseDNSQuery extracts the first question from a DNS wire-format query.
func ParseDNSQuery(pkt []byte) (QueryInfo, bool) {
	if len(pkt) < 12 {
		return QueryInfo{}, false
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&0x8000 != 0 { // QR=1 means response, not query
		return QueryInfo{}, false
	}
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return QueryInfo{}, false
	}
	name, off, ok := readDNSName(pkt, 12, 0)
	if !ok || off+4 > len(pkt) {
		return QueryInfo{}, false
	}
	return QueryInfo{
		ID:      binary.BigEndian.Uint16(pkt[0:2]),
		Domain:  strings.ToLower(strings.TrimSuffix(name, ".")),
		QType:   binary.BigEndian.Uint16(pkt[off : off+2]),
		QClass:  binary.BigEndian.Uint16(pkt[off+2 : off+4]),
		QEndOff: off + 4,
	}, true
}

// BuildFakeDNSResponse synthesizes a DNS A response returning fakeIP for a DNS query.
func BuildFakeDNSResponse(queryPkt []byte, info QueryInfo, fakeIP net.IP) []byte {
	v4 := fakeIP.To4()
	if v4 == nil || info.QEndOff > len(queryPkt) {
		return nil
	}
	resp := make([]byte, 0, info.QEndOff+16)
	resp = append(resp, queryPkt[:info.QEndOff]...)
	// Flags: QR=1, RD copied, RA=1, RCODE=0
	rd := queryPkt[2] & 0x01
	resp[2] = 0x80 | rd
	resp[3] = 0x80
	// QDCOUNT=1, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 1)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)

	// Answer: pointer to offset 12 (0xC00C), TYPE A (1), CLASS IN (1), TTL 30s, RDLENGTH 4, IPv4
	resp = append(resp,
		0xC0, 0x0C,
		0x00, 0x01,
		0x00, 0x01,
		0x00, 0x00, 0x00, 0x1E,
		0x00, 0x04,
	)
	resp = append(resp, v4...)
	return resp
}

// SniffDNSResponse parses A/AAAA answers from a DNS response packet into cache.
func SniffDNSResponse(pkt []byte, cache *Cache) {
	if cache == nil || len(pkt) < 12 {
		return
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&0x8000 == 0 { // not a response
		return
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	if qdCount == 0 || anCount == 0 {
		return
	}

	off := 12
	var queryDomain string
	for i := 0; i < qdCount; i++ {
		name, nextOff, ok := readDNSName(pkt, off, 0)
		if !ok || nextOff+4 > len(pkt) {
			return
		}
		if i == 0 {
			queryDomain = name
		}
		off = nextOff + 4
	}

	for i := 0; i < anCount; i++ {
		name, nextOff, ok := readDNSName(pkt, off, 0)
		if !ok || nextOff+10 > len(pkt) {
			return
		}
		rtype := binary.BigEndian.Uint16(pkt[nextOff : nextOff+2])
		ttlSec := binary.BigEndian.Uint32(pkt[nextOff+4 : nextOff+8])
		rdLen := int(binary.BigEndian.Uint16(pkt[nextOff+8 : nextOff+10]))
		rdataOff := nextOff + 10
		if rdataOff+rdLen > len(pkt) {
			return
		}
		domain := queryDomain
		if domain == "" {
			domain = name
		}
		if rtype == 1 && rdLen == 4 { // A
			ip := net.IP(pkt[rdataOff : rdataOff+4]).String()
			cache.Put(ip, domain, time.Duration(ttlSec)*time.Second)
		} else if rtype == 28 && rdLen == 16 { // AAAA
			ip := net.IP(pkt[rdataOff : rdataOff+16]).String()
			cache.Put(ip, domain, time.Duration(ttlSec)*time.Second)
		}
		off = rdataOff + rdLen
	}
}

func readDNSName(pkt []byte, off int, depth int) (string, int, bool) {
	if depth > 10 || off >= len(pkt) {
		return "", 0, false
	}
	var labels []string
	jumped := false
	origNext := off

	for off < len(pkt) {
		l := int(pkt[off])
		if l == 0 {
			if !jumped {
				origNext = off + 1
			}
			return strings.Join(labels, "."), origNext, true
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(pkt) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(pkt[off:off+2]) & 0x3FFF)
			if !jumped {
				origNext = off + 2
				jumped = true
			}
			sub, _, ok := readDNSName(pkt, ptr, depth+1)
			if !ok {
				return "", 0, false
			}
			if sub != "" {
				labels = append(labels, sub)
			}
			return strings.Join(labels, "."), origNext, true
		}
		off++
		if off+l > len(pkt) {
			return "", 0, false
		}
		labels = append(labels, string(pkt[off:off+l]))
		off += l
	}
	return "", 0, false
}

// SniffTLSClientHelloSNI extracts the Server Name Indication (SNI) hostname from a TLS ClientHello.
func SniffTLSClientHelloSNI(data []byte) string {
	// TLS record header: type=0x16 (Handshake), version 0x03xx, length (2)
	if len(data) < 5 || data[0] != 0x16 || data[1] != 0x03 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	if len(data) < 5+recLen {
		// Still try parsing available bytes if truncated
		recLen = len(data) - 5
	}
	hs := data[5 : 5+recLen]
	// Handshake header: msg_type=0x01 (ClientHello), length(3), client_version(2), random(32)
	if len(hs) < 38 || hs[0] != 0x01 {
		return ""
	}
	off := 38
	// Session ID
	if off >= len(hs) {
		return ""
	}
	sidLen := int(hs[off])
	off += 1 + sidLen
	// Cipher Suites
	if off+2 > len(hs) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2 + csLen
	// Compression Methods
	if off >= len(hs) {
		return ""
	}
	compLen := int(hs[off])
	off += 1 + compLen
	// Extensions
	if off+2 > len(hs) {
		return ""
	}
	extTotalLen := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2
	end := off + extTotalLen
	if end > len(hs) {
		end = len(hs)
	}
	for off+4 <= end {
		extType := binary.BigEndian.Uint16(hs[off : off+2])
		extLen := int(binary.BigEndian.Uint16(hs[off+2 : off+4]))
		off += 4
		if off+extLen > end {
			break
		}
		if extType == 0x0000 { // server_name
			ext := hs[off : off+extLen]
			if len(ext) < 5 {
				return ""
			}
			// listLen := binary.BigEndian.Uint16(ext[0:2])
			nameType := ext[2]
			nameLen := int(binary.BigEndian.Uint16(ext[3:5]))
			if nameType == 0x00 && 5+nameLen <= len(ext) {
				return strings.ToLower(string(ext[5 : 5+nameLen]))
			}
		}
		off += extLen
	}
	return ""
}

// SniffHTTPHost extracts the Host header from a plain HTTP/1.x request.
func SniffHTTPHost(data []byte) string {
	// Quick check for common HTTP methods
	methods := [][]byte{
		[]byte("GET "), []byte("POST "), []byte("PUT "), []byte("DELETE "),
		[]byte("HEAD "), []byte("OPTIONS "), []byte("PATCH "), []byte("CONNECT "),
	}
	isHTTP := false
	for _, m := range methods {
		if bytes.HasPrefix(data, m) {
			isHTTP = true
			break
		}
	}
	if !isHTTP {
		return ""
	}
	lines := bytes.Split(data, []byte("\r\n"))
	for i := 1; i < len(lines); i++ {
		if len(lines[i]) == 0 {
			break
		}
		line := string(lines[i])
		if len(line) > 5 && strings.EqualFold(line[:5], "host:") {
			host := strings.TrimSpace(line[5:])
			if h, _, err := net.SplitHostPort(host); err == nil {
				return strings.ToLower(h)
			}
			return strings.ToLower(host)
		}
	}
	return ""
}
