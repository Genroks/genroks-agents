package device

// Parsers for device facts. No build tags: they are tested on every OS.

import (
	"bufio"
	"bytes"
	"regexp"
	"strconv"
	"strings"
)

// parseOSRelease reads /etc/os-release.
func parseOSRelease(data []byte) (name, version string) {
	s := bufio.NewScanner(bytes.NewReader(data))
	for s.Scan() {
		k, v, ok := strings.Cut(s.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "NAME":
			name = v
		case "VERSION_ID":
			version = v
		}
	}
	return name, version
}

// dmiModel picks a readable model name from DMI fields. Lenovo keeps the
// marketing name ("ThinkPad T14s Gen 4") in product_version and a part number
// in product_name.
func dmiModel(vendor, productName, productVersion string) string {
	v := strings.TrimSpace(productVersion)
	if strings.EqualFold(strings.TrimSpace(vendor), "lenovo") && v != "" && !strings.EqualFold(v, "none") {
		return v
	}
	return strings.TrimSpace(productName)
}

var ioregLineRe = regexp.MustCompile(`"(IOPlatformSerialNumber|IOPlatformUUID)" = "([^"]*)"`)

// parseIoreg reads `ioreg -rd1 -c IOPlatformExpertDevice`.
func parseIoreg(out []byte) (serial, uuid string) {
	for _, m := range ioregLineRe.FindAllStringSubmatch(string(out), -1) {
		switch m[1] {
		case "IOPlatformSerialNumber":
			serial = m[2]
		case "IOPlatformUUID":
			uuid = m[2]
		}
	}
	return serial, uuid
}

// windowsProductName fixes a known quirk: Windows 11 still reports
// "Windows 10" in ProductName. Build 22000 and later is Windows 11.
func windowsProductName(productName string, build string) string {
	n, err := strconv.Atoi(strings.TrimSpace(build))
	if err == nil && n >= 22000 && strings.HasPrefix(productName, "Windows 10") {
		return "Windows 11" + strings.TrimPrefix(productName, "Windows 10")
	}
	return productName
}
