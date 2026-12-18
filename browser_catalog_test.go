package main

import (
	"context"
	"github.com/FastTLS/fastls/profile"
	generators "github.com/FastTLS/imitate"
	"testing"
)

func TestDeliveredBrowserCatalog(t *testing.T) {
	cases := map[string]string{
		"chrome/159/windows":  "chrome-159.0.8154.113",
		"edge/159/windows":    "edge-159.0.4402.70",
		"firefox/162/windows": "Firefox162.0.1",
	}
	for id, baseline := range cases {
		t.Run(id, func(t *testing.T) {
			result, err := generators.New().Resolve(context.Background(), profile.ResolveRequest{Selector: id})
			if err != nil {
				t.Fatal(err)
			}
			if result.Match.BaselineID != baseline || result.Match.ProviderVersion != "0.1.5" || result.Match.DataRevision != "browser-01937bbdc97a975e" {
				t.Fatalf("stale delivered profile: %+v", result.Match)
			}
		})
	}
}

func TestNewFirefoxSelectors(t *testing.T) {
	if got := browserSelector("firefox159"); got != "firefox/159/windows" {
		t.Fatalf("firefox159: %s", got)
	}
	if got := browserSelector("firefox160"); got != "firefox/160/windows" {
		t.Fatalf("firefox160: %s", got)
	}
	if got := browserSelector("firefox162"); got != "firefox/162/windows" {
		t.Fatalf("firefox162: %s", got)
	}
}
