import ssl,socket,sys
psk=bytes.fromhex(sys.argv[2]); cs=sys.argv[3]
c=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.check_hostname=False; c.verify_mode=ssl.CERT_NONE
c.minimum_version=ssl.TLSVersion.TLSv1_3; c.set_ciphersuites(cs) if hasattr(c,'set_ciphersuites') else None
c.set_psk_client_callback(lambda hint: ('mc1-test', psk))
try:
    s=c.wrap_socket(socket.create_connection(('127.0.0.1',int(sys.argv[1]))))
    s.send(b'ping'); print('OK', s.cipher()[0], s.recv(10))
except Exception as e: print('FAIL', e)
