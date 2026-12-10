package plist

import (
	"testing"
	"time"
)

const sample = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AutomaticCheckEnabled</key>
	<true/>
	<key>AutomaticDownload</key>
	<false/>
	<key>LastRecommendedUpdatesAvailable</key>
	<integer>2</integer>
	<key>LastSuccessfulDate</key>
	<date>2026-12-09T07:41:02Z</date>
	<key>RecommendedUpdates</key>
	<array>
		<dict>
			<key>Display Name</key>
			<string>macOS 15.2</string>
		</dict>
		<dict>
			<key>Display Name</key>
			<string>Safari</string>
		</dict>
	</array>
	<key>Blob</key>
	<data>
	AAEC
	</data>
	<key>Ratio</key>
	<real>0.5</real>
</dict>
</plist>`

func TestParse(t *testing.T) {
	d, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if b := d.Bool("AutomaticCheckEnabled"); b == nil || !*b {
		t.Fatal("AutomaticCheckEnabled")
	}
	if b := d.Bool("AutomaticDownload"); b == nil || *b {
		t.Fatal("AutomaticDownload")
	}
	if n := d.Int("LastRecommendedUpdatesAvailable"); n == nil || *n != 2 {
		t.Fatal("LastRecommendedUpdatesAvailable")
	}
	want := time.Date(2026, 12, 9, 7, 41, 2, 0, time.UTC)
	if ts := d.Time("LastSuccessfulDate"); ts == nil || !ts.Equal(want) {
		t.Fatal("LastSuccessfulDate")
	}
	updates := d.Array("RecommendedUpdates")
	if len(updates) != 2 || updates[0].(Dict).String("Display Name") != "macOS 15.2" {
		t.Fatalf("RecommendedUpdates = %#v", updates)
	}
	if b, ok := d["Blob"].([]byte); !ok || len(b) != 3 {
		t.Fatal("Blob")
	}
	if d.Bool("Missing") != nil || d.Int("Missing") != nil || d.String("Missing") != "" {
		t.Fatal("missing keys must be empty")
	}
}

func TestRejectsNonDictRoot(t *testing.T) {
	if _, err := Parse([]byte(`<plist><array></array></plist>`)); err == nil {
		t.Fatal("accepted an array root")
	}
	if _, err := Parse([]byte(`garbage`)); err == nil {
		t.Fatal("accepted garbage")
	}
}

func TestIsBinary(t *testing.T) {
	if !IsBinary([]byte("bplist00...")) || IsBinary([]byte(sample)) {
		t.Fatal("IsBinary")
	}
}
