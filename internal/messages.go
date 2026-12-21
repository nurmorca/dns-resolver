package internal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"strings"
)

const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeAAAA  uint16 = 28
)

type Record struct {
	Name   string
	Type   uint16
	Class  uint16
	TTL    uint32
	IP     net.IP // for A / AAAA
	Target string // for NS / CNAME
}

type Header struct {
	ID                                 uint16
	Flags                              uint16
	QDCount, ANCount, NSCount, ARCount uint16
}

func (h Header) RCode() int { return int(h.Flags & 0xF) }
func (h Header) AA() bool   { return h.Flags>>10&1 == 1 }
func (h Header) TC() bool   { return h.Flags>>9&1 == 1 }

func BuildQuery(id uint16, domain string, ipv6 bool) []byte {
	var buf bytes.Buffer

	// header
	binary.Write(&buf, binary.BigEndian, id)
	binary.Write(&buf, binary.BigEndian, uint16(0)) // flags
	binary.Write(&buf, binary.BigEndian, uint16(1)) // QDCOUNT
	binary.Write(&buf, binary.BigEndian, uint16(0)) // ANCOUNT
	binary.Write(&buf, binary.BigEndian, uint16(0)) // NSCOUNT
	binary.Write(&buf, binary.BigEndian, uint16(0)) // ARCOUNT

	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)

	if ipv6 {
		binary.Write(&buf, binary.BigEndian, TypeAAAA)
	} else {
		binary.Write(&buf, binary.BigEndian, TypeA)
	}
	binary.Write(&buf, binary.BigEndian, uint16(1)) // qclass which is defaulted to 1

	return buf.Bytes()
}

func parseHeader(msg []byte) (Header, error) {
	if len(msg) < 12 {
		return Header{}, errors.New("short packet")
	}
	return Header{
		ID:      binary.BigEndian.Uint16(msg[0:]),
		Flags:   binary.BigEndian.Uint16(msg[2:]),
		QDCount: binary.BigEndian.Uint16(msg[4:]),
		ANCount: binary.BigEndian.Uint16(msg[6:]),
		NSCount: binary.BigEndian.Uint16(msg[8:]),
		ARCount: binary.BigEndian.Uint16(msg[10:]),
	}, nil
}

func parseName(msg []byte, off int) (string, int, error) {
	var labels []string
	next := -1 // where parsing continues after this name
	jumps := 0

	for {
		if off >= len(msg) {
			return "", 0, errors.New("name out of bounds")
		}
		l := int(msg[off])
		switch {
		case l == 0: // end of name
			if next == -1 {
				next = off + 1
			}
			return strings.Join(labels, ".") + ".", next, nil

		case l&0xC0 == 0xC0: // compression pointer
			if off+1 >= len(msg) {
				return "", 0, errors.New("bad pointer")
			}
			if next == -1 {
				next = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
			if jumps++; jumps > 10 {
				return "", 0, errors.New("pointer loop")
			}

		default: // normal label
			off++
			if off+l > len(msg) {
				return "", 0, errors.New("label out of bounds")
			}
			labels = append(labels, string(msg[off:off+l]))
			off += l
		}
	}
}

func parseRecord(msg []byte, off int) (Record, int, error) {
	name, off, err := parseName(msg, off)
	if err != nil {
		return Record{}, 0, err
	}
	if off+10 > len(msg) {
		return Record{}, 0, errors.New("short record")
	}
	r := Record{
		Name:  name,
		Type:  binary.BigEndian.Uint16(msg[off:]),
		Class: binary.BigEndian.Uint16(msg[off+2:]),
		TTL:   binary.BigEndian.Uint32(msg[off+4:]),
	}
	rdLen := int(binary.BigEndian.Uint16(msg[off+8:]))
	off += 10
	if off+rdLen > len(msg) {
		return Record{}, 0, errors.New("rdata out of bounds")
	}

	switch r.Type {
	case 1: // A
		if rdLen == 4 {
			r.IP = net.IP(msg[off : off+4])
		}
	case 28: // AAAA
		if rdLen == 16 {
			r.IP = net.IP(msg[off : off+16])
		}
	case 2, 5:
		r.Target, _, err = parseName(msg, off)
		if err != nil {
			return Record{}, 0, err
		}
	}
	return r, off + rdLen, nil
}

func Parse(msg []byte) (Header, []Record, []Record, []Record, error) {
	h, err := parseHeader(msg)
	if err != nil {
		return h, nil, nil, nil, err
	}
	off := 12

	for i := 0; i < int(h.QDCount); i++ { // skip questions
		_, off, err = parseName(msg, off)
		if err != nil {
			return h, nil, nil, nil, err
		}
		off += 4 // type + class
	}

	read := func(n uint16) ([]Record, error) {
		var out []Record
		for i := 0; i < int(n); i++ {
			var r Record
			r, off, err = parseRecord(msg, off)
			if err != nil {
				return nil, err
			}
			out = append(out, r)
		}
		return out, nil
	}

	an, err := read(h.ANCount)
	if err != nil {
		return h, nil, nil, nil, err
	}
	ns, err := read(h.NSCount)
	if err != nil {
		return h, nil, nil, nil, err
	}
	ar, err := read(h.ARCount)
	return h, an, ns, ar, err
}

func getIPs(nsRecords []Record, arRecords []Record) {
	ips := make([]string, len(nsRecords))
	for _, ns := range nsRecords {
		for _, ar := range arRecords {
			if ns.Target == ar.Name {
				ips = append(ips, ar.IP.String())
			}
		}
	}

}
