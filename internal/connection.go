package internal

import (
	"encoding/binary"
	"io"
	"net"
	"time"
)

func GlueNSRecordsWithIPs(nsRecord []Record, arRecord []Record, ipv6 bool) []string {
	var matched []Record
	for _, ns := range nsRecord {
		for _, ar := range arRecord {
			if ns.Target == ar.Name {
				if ipv6 == false && ar.Type == TypeAAAA {
					continue
				}
				matched = append(matched, ar)
			}
		}
	}
	return GetFilteredServerIps(matched)
}

func GetFilteredServerIps(servers []Record) []string {
	var ips []string
	for _, record := range servers {
		ips = append(ips, record.IP.String())
	}
	return ips
}

func QueryAndParseUDP(server string, timeout time.Duration, query []byte) (Header, []Record, []Record, []Record, error) {
	conn, err := net.Dial("udp", net.JoinHostPort(server, "53"))
	if err != nil {
		return Header{}, nil, nil, nil, err
	}
	defer conn.Close() // closed when this exchange ends

	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(query); err != nil {
		return Header{}, nil, nil, nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return Header{}, nil, nil, nil, err
	}
	response := buf[:n]
	return Parse(response)
}

func QueryAndParseTCP(server string, timeout time.Duration, query []byte) (Header, []Record, []Record, []Record, error) {
	conn, err := net.Dial("tcp", net.JoinHostPort(server, "53"))
	if err != nil {
		return Header{}, nil, nil, nil, err
	}
	defer conn.Close() // closed when this exchange ends
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(query); err != nil {
		return Header{}, nil, nil, nil, err
	}
	var rLenBuf [2]byte
	io.ReadFull(conn, rLenBuf[:])
	rLen := binary.BigEndian.Uint16(rLenBuf[:])
	response := make([]byte, rLen)
	io.ReadFull(conn, response)
	return Parse(response)
}
