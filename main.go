package main

import (
	"dnsresolver/internal"
	"flag"
	"fmt"
	"os"
	"time"
)

var maxHops = 15

func main() {
	timeout := flag.Duration("timeout", 5*time.Second, "timeout per query")
	ipv6 := flag.Bool("ipv6", false, "can query in ipv6")
	flag.Parse()

	if flag.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: resolver [flags] <domain>")
		os.Exit(1)
	}
	domain := flag.Arg(0)
	roots := internal.GetRoots(*ipv6)
	servers := internal.GetFilteredServerIps(roots)

outer:
	for hop := 0; hop < maxHops; hop++ {
		for _, s := range servers {
			query := internal.BuildQuery(uint16(1), domain, *ipv6)
			header, r1, r2, r3, err := internal.QueryAndParseUDP(s, *timeout, query)
			if err != nil {
				fmt.Errorf("there was an error opening up connection")
				continue
			}
			if header.Flags>>15&1 == 1 {
				if header.Flags>>9&1 == 0 {
					rcode := header.Flags & 0xF
					switch rcode {
					case 0:
						if len(r1) == 0 {
							servers = internal.GlueNSRecordsWithIPs(r2, r3, *ipv6)
							continue outer
						} else if len(r1) == 1 && r1[0].Type == internal.TypeCNAME {
							domain = r1[0].Target
							break
						} else {
							fmt.Println("domain", r1[0].Name)
							for _, r := range r1 {
								fmt.Println(r.IP.String())
							}
							break outer
						}
					case 3:
						// nxdomain
						fmt.Println("no such domain (nxdomain)")
						os.Exit(1)
					case 1, 4, 5:
						continue
					default:
						fmt.Println("you shouldnt be here")
						os.Exit(1)
					}
				} else {
					header, r1, r2, r3, err := internal.QueryAndParseTCP(s, *timeout, query)
					if err != nil {
						fmt.Errorf("there was an error opening up connection")
						continue
					}
					if header.Flags>>15&1 == 1 {
						if header.Flags>>9&1 == 0 {
							rcode := header.Flags & 0xF
							switch rcode {
							case 0:
								if len(r1) == 0 {
									servers = internal.GlueNSRecordsWithIPs(r2, r3, *ipv6)
									continue outer
								} else if len(r1) == 1 && r1[0].Type == internal.TypeCNAME {
									domain = r1[0].Target
									break
								} else {
									fmt.Println("domain", r1[0].Name)
									for _, r := range r1 {
										fmt.Println(r.IP.String())
									}
									break outer
								}
							case 3:
								// nxdomain
								fmt.Println("no such domain (nxdomain)")
								os.Exit(1)
							case 1, 4, 5:
								continue
							default:
								fmt.Println("you shouldnt be here")
								os.Exit(1)
							}
						} else {
							// tcp flag is 1 in a tcp call.
							fmt.Println("you shouldnt be here")
							os.Exit(1)
						}
					}
				}
			}
		}
	}
}
