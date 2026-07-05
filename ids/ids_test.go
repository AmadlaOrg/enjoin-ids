package ids

import (
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestValidate_ValidFail2banConfig(t *testing.T) {
	enabled := true
	cfg := &Config{
		Backend: "fail2ban",
		Mode:    "prevention",
		Jails: []JailSpec{
			{
				Name:     "sshd",
				Enabled:  &enabled,
				Port:     "ssh",
				Protocol: "tcp",
				Filter:   "sshd",
				LogPath:  "/var/log/auth.log",
				MaxRetry: 5,
				FindTime: "10m",
				BanTime:  "1h",
			},
			{
				Name:     "nginx-http-auth",
				Port:     "http,https",
				Filter:   "nginx-http-auth",
				LogPath:  "/var/log/nginx/error.log",
				MaxRetry: 3,
			},
		},
		Whitelist: []string{"127.0.0.1", "10.0.0.0/8"},
	}

	result := Validate(cfg)
	assert.True(t, result.Success)
	assert.Equal(t, "valid", result.Status)
	assert.Len(t, result.Changes, 4) // 2 jails + 2 whitelist entries
	assert.Equal(t, "would_configure", result.Changes[0].Action)
	assert.Equal(t, "would_whitelist", result.Changes[2].Action)
}

func TestValidate_ValidSuricataConfig(t *testing.T) {
	cfg := &Config{
		Backend: "suricata",
		Mode:    "detection",
		Rules: []RuleSpec{
			{Name: "et-open", Source: "et/open"},
			{Name: "oisf-trafficid", Source: "oisf/trafficid"},
		},
	}

	result := Validate(cfg)
	assert.True(t, result.Success)
	assert.Equal(t, "valid", result.Status)
	assert.Len(t, result.Changes, 2)
	assert.Equal(t, "would_enable", result.Changes[0].Action)
	assert.Equal(t, "rule", result.Changes[0].Resource)
}

func TestValidate_EmptyConfig(t *testing.T) {
	cfg := &Config{}

	result := Validate(cfg)
	assert.True(t, result.Success)
	assert.Equal(t, "valid", result.Status)
	assert.Empty(t, result.Changes)
	assert.Empty(t, result.Errors)
}

func TestValidate_InvalidBackend(t *testing.T) {
	cfg := &Config{
		Backend: "invalid-backend",
	}

	result := Validate(cfg)
	assert.False(t, result.Success)
	assert.Equal(t, "invalid", result.Status)
	assert.Len(t, result.Errors, 1)
	assert.Contains(t, result.Errors[0], "unsupported backend")
}

func TestValidate_InvalidMode(t *testing.T) {
	cfg := &Config{
		Backend: "fail2ban",
		Mode:    "passive",
	}

	result := Validate(cfg)
	assert.False(t, result.Success)
	assert.Equal(t, "invalid", result.Status)
	assert.Len(t, result.Errors, 1)
	assert.Contains(t, result.Errors[0], "invalid mode")
}

func TestValidate_JailMissingName(t *testing.T) {
	cfg := &Config{
		Backend: "fail2ban",
		Jails: []JailSpec{
			{Port: "ssh", Protocol: "tcp"}, // missing name
		},
	}

	result := Validate(cfg)
	assert.False(t, result.Success)
	assert.Equal(t, "invalid", result.Status)
	assert.Len(t, result.Errors, 1)
	assert.Contains(t, result.Errors[0], "name required")
}

func TestValidate_RuleMissingSource(t *testing.T) {
	cfg := &Config{
		Backend: "suricata",
		Rules: []RuleSpec{
			{Name: "et-open"}, // missing source
		},
	}

	result := Validate(cfg)
	assert.False(t, result.Success)
	assert.Equal(t, "invalid", result.Status)
	assert.Len(t, result.Errors, 1)
	assert.Contains(t, result.Errors[0], "source required")
}

func TestApply_Fail2ban_Jails(t *testing.T) {
	origBackend := detectBackend
	defer func() { detectBackend = origBackend }()
	detectBackend = func() idsBackend { return backendFail2ban }

	origCmd := execCommand
	defer func() { execCommand = origCmd }()
	execCommand = func(name string, arg ...string) *exec.Cmd {
		return exec.Command("echo", "ok")
	}

	origWrite := writeFileFunc
	defer func() { writeFileFunc = origWrite }()
	writeFileFunc = func(path string, data []byte, perm os.FileMode) error {
		return nil
	}

	enabled := true
	cfg := &Config{
		Backend: "fail2ban",
		Jails: []JailSpec{
			{
				Name:     "sshd",
				Enabled:  &enabled,
				Port:     "ssh",
				Protocol: "tcp",
				MaxRetry: 5,
				BanTime:  "1h",
			},
		},
	}

	result := Apply(cfg)
	assert.True(t, result.Success)
	assert.Equal(t, "applied", result.Status)
	// 1 jail configured + 1 reload
	assert.Len(t, result.Changes, 2)
	assert.Equal(t, "configured", result.Changes[0].Action)
	assert.Equal(t, "jail", result.Changes[0].Resource)
	assert.Equal(t, "reloaded", result.Changes[1].Action)
}

func TestApply_Fail2ban_Whitelist(t *testing.T) {
	origBackend := detectBackend
	defer func() { detectBackend = origBackend }()
	detectBackend = func() idsBackend { return backendFail2ban }

	origCmd := execCommand
	defer func() { execCommand = origCmd }()
	execCommand = func(name string, arg ...string) *exec.Cmd {
		return exec.Command("echo", "ok")
	}

	origWrite := writeFileFunc
	defer func() { writeFileFunc = origWrite }()
	var writtenPaths []string
	writeFileFunc = func(path string, data []byte, perm os.FileMode) error {
		writtenPaths = append(writtenPaths, path)
		return nil
	}

	cfg := &Config{
		Backend:   "fail2ban",
		Whitelist: []string{"127.0.0.1", "10.0.0.0/8"},
	}

	result := Apply(cfg)
	assert.True(t, result.Success)
	assert.Equal(t, "applied", result.Status)
	// whitelist + reload
	assert.Len(t, result.Changes, 2)
	assert.Equal(t, "configured", result.Changes[0].Action)
	assert.Equal(t, "whitelist", result.Changes[0].Resource)
	assert.Contains(t, writtenPaths, "/etc/fail2ban/jail.local")
}

func TestApply_CrowdSec(t *testing.T) {
	origBackend := detectBackend
	defer func() { detectBackend = origBackend }()
	detectBackend = func() idsBackend { return backendCrowdSec }

	origCmd := execCommand
	defer func() { execCommand = origCmd }()
	execCommand = func(name string, arg ...string) *exec.Cmd {
		return exec.Command("echo", "ok")
	}

	cfg := &Config{
		Backend: "crowdsec",
		Jails: []JailSpec{
			{Name: "crowdsecurity/ssh-bf"},
		},
		Whitelist: []string{"192.168.1.0/24"},
	}

	result := Apply(cfg)
	assert.True(t, result.Success)
	assert.Equal(t, "applied", result.Status)
	// 1 scenario installed + 1 whitelist + 1 restart
	assert.Len(t, result.Changes, 3)
	assert.Equal(t, "installed", result.Changes[0].Action)
	assert.Equal(t, "whitelisted", result.Changes[1].Action)
	assert.Equal(t, "restarted", result.Changes[2].Action)
}

func TestApply_Suricata(t *testing.T) {
	origBackend := detectBackend
	defer func() { detectBackend = origBackend }()
	detectBackend = func() idsBackend { return backendSuricata }

	origCmd := execCommand
	defer func() { execCommand = origCmd }()
	execCommand = func(name string, arg ...string) *exec.Cmd {
		return exec.Command("echo", "ok")
	}

	cfg := &Config{
		Backend: "suricata",
		Mode:    "detection",
		Rules: []RuleSpec{
			{Name: "et-open", Source: "et/open"},
		},
	}

	result := Apply(cfg)
	assert.True(t, result.Success)
	assert.Equal(t, "applied", result.Status)
	// 1 rule enabled + 1 suricata-update + 1 reload
	assert.Len(t, result.Changes, 3)
	assert.Equal(t, "enabled", result.Changes[0].Action)
	assert.Equal(t, "updated", result.Changes[1].Action)
	assert.Equal(t, "reloaded", result.Changes[2].Action)
}

func TestApply_NoBackendDetected(t *testing.T) {
	origBackend := detectBackend
	defer func() { detectBackend = origBackend }()
	detectBackend = func() idsBackend { return backendUnknown }

	cfg := &Config{}

	result := Apply(cfg)
	assert.False(t, result.Success)
	assert.Equal(t, "failed", result.Status)
	assert.Len(t, result.Errors, 1)
	assert.Contains(t, result.Errors[0], "no supported IDS backend detected")
}

func TestApply_EmptyJails(t *testing.T) {
	origBackend := detectBackend
	defer func() { detectBackend = origBackend }()
	detectBackend = func() idsBackend { return backendFail2ban }

	origCmd := execCommand
	defer func() { execCommand = origCmd }()
	execCommand = func(name string, arg ...string) *exec.Cmd {
		return exec.Command("echo", "ok")
	}

	origWrite := writeFileFunc
	defer func() { writeFileFunc = origWrite }()
	writeFileFunc = func(path string, data []byte, perm os.FileMode) error {
		return nil
	}

	cfg := &Config{
		Backend: "fail2ban",
	}

	result := Apply(cfg)
	assert.True(t, result.Success)
	assert.Equal(t, "applied", result.Status)
	// Only reload, no jail changes
	assert.Len(t, result.Changes, 1)
	assert.Equal(t, "reloaded", result.Changes[0].Action)
}

func TestDetectIDSBackend(t *testing.T) {
	// Just verify the function runs without panic
	b := detectIDSBackend()
	assert.True(t, b == backendFail2ban || b == backendOSSEC || b == backendSuricata ||
		b == backendSnort || b == backendCrowdSec || b == backendUnknown)
}
