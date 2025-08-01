package vars

import "net"

var DefaultListenAddr = &net.TCPAddr{Port: 49183}

var Protocols = []string{"tcp", "udp"}
