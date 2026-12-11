package abi_tests

/*
#cgo LDFLAGS: -L${SRCDIR}/../target/debug -lxrust -Wl,-rpath,${SRCDIR}/../target/debug
#include <stdint.h>
#include <stdlib.h>

extern uint32_t xrust_abi_version(void);
extern void xrust_abi_free_string(char *ptr);
extern char *xrust_abi_parse_policy_json(const char *json, uint32_t level);
extern char *xrust_abi_parse_sockopt_json(const char *json);
extern char *xrust_abi_validate_config_json(const char *json);
extern char *xrust_abi_domain_trie_match(const char *rules_json, const char *query);
extern char *xrust_abi_route_eval_json(const char *config_json, const char *request_json);
extern char *xrust_abi_vless_parse_request(const uint8_t *data, size_t len);
extern char *xrust_abi_vision_unpad_roundtrip(const char *uuid_str, const char *chunks_json);
extern char *xrust_abi_reality_validate_json(const char *json);
extern char *xrust_abi_tls_extract_sni(const uint8_t *data, size_t len);
extern char *xrust_abi_xhttp_parse_config_json(const char *json);
extern char *xrust_abi_hysteria_inbound_json(const char *json);
extern char *xrust_abi_hysteria2_tcp_frame_roundtrip(const char *addr, const char *pad, const uint8_t *raw_wire, size_t raw_len);
extern char *xrust_abi_hysteria2_udp_frame_roundtrip(uint32_t session_id, uint16_t packet_id, const char *addr, const uint8_t *payload, size_t payload_len, size_t max_datagram);
*/
import "C"
import "unsafe"

func ABIVersion() uint32 {
	return uint32(C.xrust_abi_version())
}

func ParsePolicyJSON(jsonStr string, level uint32) string {
	cs := C.CString(jsonStr)
	defer C.free(unsafe.Pointer(cs))
	res := C.xrust_abi_parse_policy_json(cs, C.uint32_t(level))
	defer C.xrust_abi_free_string(res)
	return C.GoString(res)
}

func ParseSockoptJSON(jsonStr string) string {
	cs := C.CString(jsonStr)
	defer C.free(unsafe.Pointer(cs))
	res := C.xrust_abi_parse_sockopt_json(cs)
	defer C.xrust_abi_free_string(res)
	return C.GoString(res)
}

func ValidateConfigJSON(jsonStr string) string {
	cs := C.CString(jsonStr)
	defer C.free(unsafe.Pointer(cs))
	res := C.xrust_abi_validate_config_json(cs)
	defer C.xrust_abi_free_string(res)
	return C.GoString(res)
}

func DomainTrieMatch(rulesJSON, query string) string {
	cr := C.CString(rulesJSON)
	defer C.free(unsafe.Pointer(cr))
	cq := C.CString(query)
	defer C.free(unsafe.Pointer(cq))
	res := C.xrust_abi_domain_trie_match(cr, cq)
	defer C.xrust_abi_free_string(res)
	return C.GoString(res)
}

func RouteEvalJSON(configJSON, requestJSON string) string {
	cc := C.CString(configJSON)
	defer C.free(unsafe.Pointer(cc))
	cr := C.CString(requestJSON)
	defer C.free(unsafe.Pointer(cr))
	res := C.xrust_abi_route_eval_json(cc, cr)
	defer C.xrust_abi_free_string(res)
	return C.GoString(res)
}

func VlessParseRequest(data []byte) string {
	var ptr *C.uint8_t
	if len(data) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&data[0]))
	}
	res := C.xrust_abi_vless_parse_request(ptr, C.size_t(len(data)))
	defer C.xrust_abi_free_string(res)
	return C.GoString(res)
}

func VisionUnpadRoundtrip(uuidStr, chunksJSON string) string {
	cu := C.CString(uuidStr)
	defer C.free(unsafe.Pointer(cu))
	cc := C.CString(chunksJSON)
	defer C.free(unsafe.Pointer(cc))
	res := C.xrust_abi_vision_unpad_roundtrip(cu, cc)
	defer C.xrust_abi_free_string(res)
	return C.GoString(res)
}

func RealityValidateJSON(jsonStr string) string {
	cs := C.CString(jsonStr)
	defer C.free(unsafe.Pointer(cs))
	res := C.xrust_abi_reality_validate_json(cs)
	defer C.xrust_abi_free_string(res)
	return C.GoString(res)
}

func TlsExtractSNI(data []byte) string {
	var ptr *C.uint8_t
	if len(data) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&data[0]))
	}
	res := C.xrust_abi_tls_extract_sni(ptr, C.size_t(len(data)))
	defer C.xrust_abi_free_string(res)
	return C.GoString(res)
}

func XhttpParseConfigJSON(jsonStr string) string {
	cs := C.CString(jsonStr)
	defer C.free(unsafe.Pointer(cs))
	res := C.xrust_abi_xhttp_parse_config_json(cs)
	defer C.xrust_abi_free_string(res)
	return C.GoString(res)
}

func Hysteria2TCPFrameRoundtrip(addr, pad string, rawWire []byte) string {
	ca := C.CString(addr)
	defer C.free(unsafe.Pointer(ca))
	cp := C.CString(pad)
	defer C.free(unsafe.Pointer(cp))
	var ptr *C.uint8_t
	if len(rawWire) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&rawWire[0]))
	}
	res := C.xrust_abi_hysteria2_tcp_frame_roundtrip(ca, cp, ptr, C.size_t(len(rawWire)))
	defer C.xrust_abi_free_string(res)
	return C.GoString(res)
}

func Hysteria2UDPFrameRoundtrip(sessionID uint32, packetID uint16, addr string, payload []byte, maxDatagram int) string {
	ca := C.CString(addr)
	defer C.free(unsafe.Pointer(ca))
	var ptr *C.uint8_t
	if len(payload) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&payload[0]))
	}
	res := C.xrust_abi_hysteria2_udp_frame_roundtrip(
		C.uint32_t(sessionID),
		C.uint16_t(packetID),
		ca,
		ptr,
		C.size_t(len(payload)),
		C.size_t(maxDatagram),
	)
	defer C.xrust_abi_free_string(res)
	return C.GoString(res)
}

func HysteriaInboundJSON(jsonStr string) string {
	cs := C.CString(jsonStr)
	defer C.free(unsafe.Pointer(cs))
	res := C.xrust_abi_hysteria_inbound_json(cs)
	defer C.xrust_abi_free_string(res)
	return C.GoString(res)
}
