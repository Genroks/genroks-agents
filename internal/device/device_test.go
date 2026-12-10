package device

import "testing"

func TestSanitizeSerial(t *testing.T) {
	for in, want := range map[string]string{
		"  PF3ABC12  ":           "PF3ABC12",
		"To be filled by O.E.M.": "",
		"Default string":         "",
		"0000000000":             "",
		"0":                      "",
		"VMware-56 4d 1a":        "VMware-56 4d 1a",
		"C02XK1ZQJG5H\x00":       "C02XK1ZQJG5H",
	} {
		if got := sanitizeSerial(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestHashMachineIDIsStableAndNeverRaw(t *testing.T) {
	a := hashMachineID("4C4C4544-0042-3510-8051-C3C04F4D3732")
	b := hashMachineID("4c4c4544-0042-3510-8051-c3c04f4d3732\n")
	if a != b || len(a) != 64 {
		t.Fatalf("hash must ignore case and whitespace: %s %s", a, b)
	}
	if hashMachineID("") != "" {
		t.Fatal("empty id must stay empty")
	}
}

func TestParsers(t *testing.T) {
	name, version := parseOSRelease([]byte("PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n"))
	if name != "Ubuntu" || version != "24.04" {
		t.Fatalf("os-release: %q %q", name, version)
	}
	if m := dmiModel("LENOVO", "21L10035CX", "ThinkPad T14s Gen 4"); m != "ThinkPad T14s Gen 4" {
		t.Fatalf("lenovo: %q", m)
	}
	if m := dmiModel("Dell Inc.", "Latitude 7440", "1.0"); m != "Latitude 7440" {
		t.Fatalf("dell: %q", m)
	}
	serial, uuid := parseIoreg([]byte(`+-o J314sAP  <class IOPlatformExpertDevice>
    {
      "IOPlatformSerialNumber" = "C02XK1ZQJG5H"
      "IOPlatformUUID" = "0A1B2C3D-0000-1111-2222-333344445555"
    }`))
	if serial != "C02XK1ZQJG5H" || uuid != "0A1B2C3D-0000-1111-2222-333344445555" {
		t.Fatalf("ioreg: %q %q", serial, uuid)
	}
	if n := windowsProductName("Windows 10 Pro", "22631"); n != "Windows 11 Pro" {
		t.Fatalf("win11: %q", n)
	}
	if n := windowsProductName("Windows 10 Pro", "19045"); n != "Windows 10 Pro" {
		t.Fatalf("win10: %q", n)
	}
}
