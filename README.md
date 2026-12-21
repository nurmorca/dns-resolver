# dns resolver

a recursive dns resolver written in go. it starts at the root servers and follows referrals down to the authoritative server to find a domain's ip address.

## usage

go into the repository directory and run:

```
go run main.go <address>
```

example:

```
go run main.go example.com
```

### options

* `-ipv` :  query for the ipv6 address (aaaa record) instead of ipv4 (default is false)
* `-timeout`: timeout for each query, e.g. `2s` or `500ms` (default is `5s` )

flags must come **before** the address:

```
go run main.go -ipv example.com
go run main.go -timeout 2s example.com
go run main.go -ipv -timeout 2s example.com
```