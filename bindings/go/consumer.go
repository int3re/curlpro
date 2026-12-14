// Command consumer checks the Go API from a standalone module in CI.
package main

import (
	"fmt"
	"log"
	"os"

	"github.com/curlpro/curlpro"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: consumer <profile directory>")
	}
	if _, err := curlpro.LoadProfiles(os.Args[1]); err != nil {
		log.Fatal(err)
	}
	s, err := curlpro.NewSession("chrome-151-windows", curlpro.DefaultOptions())
	if err != nil {
		log.Fatal(err)
	}
	defer s.Close()
	fp, err := s.Fingerprint("https://example.com/")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(curlpro.Version, fp.JA4)
}
