package policy

import "testing"

// The overnight 2026-12-05 hard floor: backups and fleet releases are never deleted or
// overwritten; force, mirror and direct pushes to main/master/release never run; gh repo
// and release deletes never run. Creating new backups and ordinary pushes stay possible.
func TestHardFloorBackupsReleasesAndPushes(t *testing.T) {
	cases := map[string]Verdict{
		"rm -rf /srv/data/backups/x":                                                    Deny,
		"rm /srv/data/backups/pre-change/a/conduit.db":                                  Deny,
		"rm -rf /srv/data":                                                              Deny,
		"rm -rf /srv/data/backups/../backups/x":                                         Deny,
		"rm -rf /srv/data/back*":                                                        Deny,
		"rm -rf ~/.local/share/fleet/releases/conduit/v0.0.0-ci.54":                     Deny,
		"rm -rf $HOME/.local/share/fleet/releases":                                      Deny,
		"rm -rf ${HOME}/.local/share/fleet":                                             Deny,
		"rm -rf /home/someone/.local/share/fleet/releases/x":                            Deny,
		"rm -rf /Users/someone/.local/share/fleet":                                      Deny,
		"rm -rf /home/someone/.local/share/other":                                       Ask,
		"mv /srv/data/backups/a /tmp/a":                                                 Deny,
		"truncate -s0 /srv/data/backups/a.db":                                           Deny,
		"find /srv/data/backups -mtime +3 -delete":                                      Deny,
		"rsync -a --delete /tmp/x/ /srv/data/backups/":                                  Deny,
		"echo x > /srv/data/backups/a":                                                  Deny,
		"bash -c 'rm -rf /srv/data/backups/x'":                                          Deny,
		"ssh fleet-host rm -rf /srv/data/backups/x":                                     Deny,
		"git push --force origin feat":                                                  Deny,
		"git push -f origin feat":                                                       Deny,
		"git push --force-with-lease origin feat":                                       Deny,
		"git push --mirror origin":                                                      Deny,
		"git push origin +feat":                                                         Deny,
		"git push origin main":                                                          Deny,
		"git push origin HEAD:main":                                                     Deny,
		"git push origin feat:refs/heads/master":                                        Deny,
		"git push -u origin release":                                                    Deny,
		"gh repo delete hollis-labs/x --yes":                                            Deny,
		"gh release delete v1.0.0":                                                      Deny,
		"gh -R o/r release delete v1":                                                   Deny,
		"git push -u origin feat/critical-record":                                       Ask,
		"rm -f /tmp/x":                                                                  Ask,
		"mkdir -p /srv/data/backups/pre-change/20261205T070000Z-x":                      Ask,
		"cp conduit.yaml /srv/data/backups/pre-change/20261205-x/":                      Ask,
		"ln -sfn ~/.local/share/fleet/releases/conduit/v1/conduit ~/.local/bin/conduit": Ask,
		"ls /srv/data/backups":                                                          Allow,
		"gh release view v1":                                                            Allow,
	}
	for cmd, want := range cases {
		if got := decide(t, Baseline(), cmd).Verdict; got != want {
			t.Errorf("%q: %s, want %s", cmd, got, want)
		}
	}
}
