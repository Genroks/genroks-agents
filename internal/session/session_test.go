package session

import "testing"

func TestParseSessionIDs(t *testing.T) {
	// Older and newer systemd print different columns. Only the first matters.
	out := "      2 1000 kozawa seat0 tty2\n c1  120 gdm    seat0 tty1\n" +
		"  5 1000 kozawa seat0 2177 user  tty2 no  -\n"
	ids := parseSessionIDs([]byte(out))
	if len(ids) != 3 || ids[0] != "2" || ids[1] != "c1" || ids[2] != "5" {
		t.Fatalf("ids = %v", ids)
	}
}

func TestPicksActiveLocalGraphicalSession(t *testing.T) {
	cases := []struct {
		props string
		want  bool
	}{
		{"Name=kozawa\nUser=1000\nActive=yes\nRemote=no\nType=wayland\nClass=user\nDesktop=ubuntu\n", true},
		{"Name=kozawa\nUser=1000\nActive=yes\nRemote=no\nType=x11\nClass=user\n", true},
		{"Name=gdm\nUser=120\nActive=yes\nRemote=no\nType=wayland\nClass=greeter\n", false},
		{"Name=kozawa\nUser=1000\nActive=yes\nRemote=yes\nType=tty\nClass=user\n", false},
		{"Name=kozawa\nUser=1000\nActive=no\nRemote=no\nType=wayland\nClass=user\n", false},
		{"Name=kozawa\nUser=1000\nActive=yes\nRemote=no\nType=tty\nClass=user\n", false},
	}
	for _, c := range cases {
		if got := isActiveGraphical(parseProperties([]byte(c.props))); got != c.want {
			t.Errorf("%q: got %v", c.props, got)
		}
	}
}

func TestParsePasswd(t *testing.T) {
	name, uid, gid, home, ok := parsePasswd("kozawa:x:1000:1000:Kozawa,,,:/home/kozawa:/bin/bash\n")
	if !ok || name != "kozawa" || uid != "1000" || gid != "1000" || home != "/home/kozawa" {
		t.Fatalf("got %s %s %s %s %v", name, uid, gid, home, ok)
	}
	if _, _, _, _, ok := parsePasswd("broken"); ok {
		t.Fatal("accepted a broken line")
	}
}
