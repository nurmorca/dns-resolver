package internal

import (
	"bufio"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
)

func GetRoots(ipv6 bool) []Record {
	f, err := os.Open("./named.root.txt")
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()

	var serverList []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, ".") {
			continue
		}
		serverList = append(serverList, line)
	}
	if err := scanner.Err(); err != nil {
		log.Fatal(err)
	}

	var servers []Record
	var qtype uint16
	var ttl uint64

	for i := range serverList {
		parts := strings.Fields(serverList[i])
		if parts[2] == "A" {
			qtype = TypeA
		} else {
			qtype = TypeAAAA
		}

		if ipv6 == false && qtype == TypeAAAA {
			continue
		}

		ttl, err = strconv.ParseUint(parts[1], 10, 32)
		if err != nil {
			return nil
		}
		servers = append(servers, Record{
			Name: parts[0],
			TTL:  uint32(ttl),
			Type: qtype,
			IP:   net.ParseIP(parts[3]),
		})
	}
	return servers
}
