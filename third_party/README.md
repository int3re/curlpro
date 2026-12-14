# Protocol libraries shipped with the Go module

These sources were moved from the repository's vendor tree. Their imports
use the module prefix `github.com/curlpro/curlpro/third_party/`. A downstream
Go build therefore compiles the same local changes as the native library.

| Directory | Upstream | Base version |
| --- | --- | --- |
| fhttp | github.com/bogdanfinn/fhttp | v0.6.8 |
| utls | github.com/refraction-networking/utls | v1.8.3-0.20260802151714-23b1dac19c06 |
| uquic | github.com/refraction-networking/uquic | v0.0.7-0.20260804184259-837c7ce1b72b |
| clienthellod | github.com/refraction-networking/clienthellod | v0.5.0-alpha2 |

Keep the four directories in the root module. Preserve their notices and
import paths when refreshing the sources. The clienthellod copy shares uTLS
types with uQUIC. The separate bogdanfinn/utls dependency remains in vendor.

The existing patch scripts target the local fhttp and utls trees.
When updating uquic, review the local changes to conn_id_manager.go and
u_conn_id_manager.go separately. The scripts do not recreate those edits.

Run `go mod tidy` and `go mod vendor` for ordinary dependencies. Verify both
`go build -mod=readonly .` and `go build -mod=vendor .`, then run the
[standalone consumer](../bindings/go/README.md) and the native test suite.
