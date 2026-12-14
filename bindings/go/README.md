# Go

Go does not use the C ABI. A `c-shared` library carries its own Go runtime and a
Go program cannot load one, so the module exports the core itself as the root
package — [curlpro.go](../../curlpro.go):

```go
import "github.com/curlpro/curlpro"

if _, err := curlpro.LoadProfiles("profiles"); err != nil { log.Fatal(err) }
s, err := curlpro.NewSession("chrome-158-windows", curlpro.DefaultOptions())
if err != nil { log.Fatal(err) }
defer s.Close()

resp, err := s.Do(&curlpro.Request{Method: "GET", URL: "https://example.com/"})
if err != nil {
	log.Fatal(curlpro.Code(err), err) // timeout, proxy, configuration, …
}
fmt.Println(resp.Status, resp.Proto, len(resp.Body))
```

- `curlpro.Session`, `Options`, `Request`, `Response`, `Stream`, `WebSocket`,
  `Fingerprint`, `Cookie`… are aliases of the core types: their methods are the
  core's (`Do`, `DoStream`, `DialWebSocket`, `Fingerprint`, `PreviewHeaders`,
  `Cookies`, `SetHeader`…).
- `DefaultOptions()` are a browser's; the zero `Options` switch profile headers,
  redirects and cookies off.
- `LoadProfilesFS` takes an `embed.FS`, so a binary can carry its profiles.
- No cgo: `CGO_ENABLED=0` builds work, and cross-compilation is plain `GOOS=…`.

## Using a checkout

The module path is `github.com/curlpro/curlpro`. The source repository is
`github.com/int3re/curlpro`. To use a local checkout, run these commands from
an empty directory with Go 1.27. Set `root` to the absolute checkout path.

```sh
root=/path/to/curlpro
go mod init example.org/consumer
go mod edit -replace="github.com/curlpro/curlpro=$root"
go mod edit -require=github.com/curlpro/curlpro@v0.0.0
cp "$root/bindings/go/consumer.go" .
go run -mod=mod . "$root/profiles"
```

[consumer.go](consumer.go) computes a fingerprint locally. The first build
may download ordinary Go dependencies. The [local protocol libraries](../../third_party/README.md)
ship in the module, so only curlpro itself needs a replacement.
For an offline application build, run `go mod vendor` in the consumer while
its dependencies are available. The application can then build with
`go build -mod=vendor .`.
