// Apple Network framework TLS 1.3 external-PSK test.
// usage: apple client|server PORT PSKHEX IDENTITY
import Foundation
import Network

let a = CommandLine.arguments
let role = a[1], port = UInt16(a[2])!, hex = a[3], ident = a[4]
var bytes = [UInt8](); var i = hex.startIndex
while i < hex.endIndex { let j = hex.index(i, offsetBy: 2); bytes.append(UInt8(hex[i..<j], radix: 16)!); i = j }

func tlsOptions() -> NWProtocolTLS.Options {
    let t = NWProtocolTLS.Options()
    let so = t.securityProtocolOptions
    let pskData = bytes.withUnsafeBytes { DispatchData(bytes: $0) } as __DispatchData
    let idData = Array(ident.utf8).withUnsafeBytes { DispatchData(bytes: $0) } as __DispatchData
    sec_protocol_options_add_pre_shared_key(so, pskData, idData)
    let env = ProcessInfo.processInfo.environment
    let ver: tls_protocol_version_t = env["VER"] == "12" ? .TLSv12 : .TLSv13
    if env["NOMIN"] == nil { sec_protocol_options_set_min_tls_protocol_version(so, ver) }
    sec_protocol_options_set_max_tls_protocol_version(so, ver)
    if let cs = env["CS"], let v = UInt16(cs, radix: 16) { sec_protocol_options_append_tls_ciphersuite(so, tls_ciphersuite_t(rawValue: v)!) }
    return t
}
func report(_ c: NWConnection, _ tag: String) {
    if let m = c.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata {
        let so = m.securityProtocolMetadata
        let v = sec_protocol_metadata_get_negotiated_tls_protocol_version(so)
        let cs = sec_protocol_metadata_get_negotiated_tls_ciphersuite(so)
        print("OK \(tag) version=0x\(String(v.rawValue, radix: 16)) cipher=0x\(String(cs.rawValue, radix: 16))")
    } else { print("OK \(tag) (no metadata)") }
}
let params = NWParameters(tls: tlsOptions())
if role == "client" {
    let c = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!, using: params)
    c.stateUpdateHandler = { s in
        switch s {
        case .ready:
            c.send(content: "ping".data(using: .utf8), completion: .contentProcessed { _ in })
            c.receive(minimumIncompleteLength: 1, maximumLength: 64) { d, _, _, e in
                report(c, "echo=\(d.flatMap { String(data: $0, encoding: .utf8) } ?? "nil")"); exit(0) }
        case .failed(let e): print("FAIL \(e)"); exit(1)
        case .waiting(let e): print("FAIL waiting \(e)"); exit(1)
        default: break
        }
    }
    c.start(queue: .main)
} else {
    let l = try! NWListener(using: params, on: NWEndpoint.Port(rawValue: port)!)
    l.stateUpdateHandler = { s in if case .ready = s { print("LISTENING"); fflush(stdout) } }
    l.newConnectionHandler = { c in
        c.stateUpdateHandler = { s in
            switch s {
            case .ready:
                c.receive(minimumIncompleteLength: 1, maximumLength: 64) { d, _, _, _ in
                    c.send(content: d, completion: .contentProcessed { _ in report(c, "server"); exit(0) }) }
            case .failed(let e): print("FAIL \(e)"); exit(1)
            default: break
            }
        }
        c.start(queue: .main)
    }
    l.start(queue: .main)
}
DispatchQueue.main.asyncAfter(deadline: .now() + 8) { print("FAIL timeout"); exit(1) }
dispatchMain()
