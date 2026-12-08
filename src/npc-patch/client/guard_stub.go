//go:build !windows
// +build !windows

package client

import "net"

type guardLink struct {
	targetPort uint16
}

type guardConnection struct{}

func guardCheckLink(connType, target, remoteAddr string) (guardLink, bool) {
	return guardLink{}, false
}

func (guardLink) open(net.Conn) guardConnection { return guardConnection{} }

func (guardConnection) close() {}
