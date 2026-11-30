package shell

import "testing"

func TestParsePasswdLine(t *testing.T) {
	u, ok := parsePasswdLine("jpajic:x:1001:1002:Jan,,,:/home/jpajic:/bin/bash", "jpajic")
	if !ok || u.UID != 1001 || u.GID != 1002 || u.Home != "/home/jpajic" || u.Shell != "/bin/bash" {
		t.Fatalf("%+v %v", u, ok)
	}
	for _, l := range []string{"other:x:1:1::/h:/bin/sh", "jpajic:x:a:1::/h:/bin/sh", "jpajic:x:1:1:/h", "jpajic:x:1:1:::/h:/bin/sh:extra", "jpajic:x:-1:1::/h:/bin/sh"} {
		if _, ok := parsePasswdLine(l, "jpajic"); ok {
			t.Errorf("%q accepted", l)
		}
	}
}

func TestLoginShellOK(t *testing.T) {
	shells := []byte("# /etc/shells\n/bin/sh\n/bin/bash\n/usr/sbin/nologin\n/bin/false\n  /usr/bin/zsh  \n")
	for sh, want := range map[string]bool{
		"/bin/bash": true, "/bin/sh": true, "/usr/bin/zsh": true,
		"/usr/sbin/nologin": false, "/bin/false": false, // listed, but never a login
		"/bin/csh": false, "": false, "bash": false, "/bin/../bin/bash": false,
	} {
		if got := LoginShellOK(sh, shells); got != want {
			t.Errorf("%q: %v, want %v", sh, got, want)
		}
	}
	if LoginShellOK("/bin/bash", nil) {
		t.Error("no /etc/shells must refuse")
	}
}

func TestHostUserLookupRefusesBadNamesWithoutLooking(t *testing.T) {
	for _, n := range []string{"", "Root", "a b", "../x", "-x", "a;b", "1abc"} {
		if _, err := HostUserLookup(n); err != ErrNoUser {
			t.Errorf("%q: %v", n, err)
		}
	}
}

func TestLookupPasswdFile(t *testing.T) {
	// the real file of the test host: root exists and is uid 0
	u, err := lookupPasswdFile("/etc/passwd", "root")
	if err != nil || u.UID != 0 {
		t.Fatalf("%+v %v", u, err)
	}
	if _, err := lookupPasswdFile("/etc/passwd", "no_such_user_sencai"); err != ErrNoUser {
		t.Fatalf("%v", err)
	}
}
