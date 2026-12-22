package main

import (
	"bytes"
	"context"
	"testing"
)

func TestVersionPrintsBuildVersion(t *testing.T) {
	old := version
	t.Cleanup(func() { version = old })
	version = "v1.2.3"

	var out bytes.Buffer
	if err := run(context.Background(), []string{"version"}, &out, func(string) string { return "" }); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "v1.2.3\n" {
		t.Fatalf("got %q, want %q", got, "v1.2.3\n")
	}
}
