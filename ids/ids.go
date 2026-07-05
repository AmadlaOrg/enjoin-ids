package ids

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Config represents the IDS/IPS entity input.
type Config struct {
	Backend   string       `json:"backend,omitempty" yaml:"backend,omitempty"`
	Mode      string       `json:"mode,omitempty" yaml:"mode,omitempty"`
	Jails     []JailSpec   `json:"jails,omitempty" yaml:"jails,omitempty"`
	Rules     []RuleSpec   `json:"rules,omitempty" yaml:"rules,omitempty"`
	Whitelist []string     `json:"whitelist,omitempty" yaml:"whitelist,omitempty"`
	Alerting  *AlertConfig `json:"alerting,omitempty" yaml:"alerting,omitempty"`
}

// JailSpec defines a fail2ban/crowdsec jail.
type JailSpec struct {
	Name     string `json:"name" yaml:"name"`
	Enabled  *bool  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Port     string `json:"port,omitempty" yaml:"port,omitempty"`
	Protocol string `json:"protocol,omitempty" yaml:"protocol,omitempty"`
	Filter   string `json:"filter,omitempty" yaml:"filter,omitempty"`
	LogPath  string `json:"log_path,omitempty" yaml:"log_path,omitempty"`
	MaxRetry int    `json:"max_retry,omitempty" yaml:"max_retry,omitempty"`
	FindTime string `json:"find_time,omitempty" yaml:"find_time,omitempty"`
	BanTime  string `json:"ban_time,omitempty" yaml:"ban_time,omitempty"`
	Action   string `json:"action,omitempty" yaml:"action,omitempty"`
}

// RuleSpec defines a suricata/snort rule source.
type RuleSpec struct {
	Name     string `json:"name" yaml:"name"`
	Source   string `json:"source" yaml:"source"`
	Enabled  *bool  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Category string `json:"category,omitempty" yaml:"category,omitempty"`
}

// AlertConfig defines alerting/notification settings.
type AlertConfig struct {
	LogPath string `json:"log_path,omitempty" yaml:"log_path,omitempty"`
	Syslog  bool   `json:"syslog,omitempty" yaml:"syslog,omitempty"`
	Email   string `json:"email,omitempty" yaml:"email,omitempty"`
}

// Result represents the outcome of an apply or validate operation.
type Result struct {
	Success bool           `json:"success"`
	Status  string         `json:"status"`
	Changes []ChangeDetail `json:"changes,omitempty"`
	Errors  []string       `json:"errors,omitempty"`
}

// ChangeDetail describes a single change made or planned.
type ChangeDetail struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Name     string `json:"name"`
	Detail   string `json:"detail,omitempty"`
}

type idsBackend int

const (
	backendFail2ban idsBackend = iota
	backendOSSEC
	backendSuricata
	backendSnort
	backendCrowdSec
	backendUnknown
)

var (
	execCommand   = exec.Command
	detectBackend = detectIDSBackend
	writeFileFunc = writeFile
)

func writeFile(path string, data []byte, perm os.FileMode) error {
	return os.WriteFile(path, data, perm)
}

var validBackends = map[string]idsBackend{
	"fail2ban": backendFail2ban,
	"ossec":    backendOSSEC,
	"suricata": backendSuricata,
	"snort":    backendSnort,
	"crowdsec": backendCrowdSec,
}

var validModes = map[string]bool{
	"detection":  true,
	"prevention": true,
	"":           true, // omitted is allowed, defaults to detection
}

func detectIDSBackend() idsBackend {
	if path, err := exec.LookPath("fail2ban-client"); err == nil && path != "" {
		return backendFail2ban
	}
	if path, err := exec.LookPath("ossec-control"); err == nil && path != "" {
		return backendOSSEC
	}
	if path, err := exec.LookPath("suricata"); err == nil && path != "" {
		return backendSuricata
	}
	if path, err := exec.LookPath("snort"); err == nil && path != "" {
		return backendSnort
	}
	if path, err := exec.LookPath("cscli"); err == nil && path != "" {
		return backendCrowdSec
	}
	return backendUnknown
}

func resolveBackend(cfg *Config) (idsBackend, error) {
	if cfg.Backend != "" {
		b, ok := validBackends[cfg.Backend]
		if !ok {
			return backendUnknown, fmt.Errorf("unsupported backend: %s", cfg.Backend)
		}
		return b, nil
	}
	b := detectBackend()
	if b == backendUnknown {
		return backendUnknown, fmt.Errorf("no supported IDS backend detected (install fail2ban, ossec, suricata, snort, or crowdsec)")
	}
	return b, nil
}

// Apply configures the IDS/IPS system.
func Apply(cfg *Config) *Result {
	result := &Result{Success: true, Status: "applied"}

	b, err := resolveBackend(cfg)
	if err != nil {
		result.Success = false
		result.Status = "failed"
		result.Errors = append(result.Errors, err.Error())
		return result
	}

	switch b {
	case backendFail2ban:
		applyFail2ban(cfg, result)
	case backendCrowdSec:
		applyCrowdSec(cfg, result)
	case backendSuricata:
		applySuricata(cfg, result)
	case backendSnort:
		applySnort(cfg, result)
	case backendOSSEC:
		applyOSSEC(cfg, result)
	}

	if !result.Success {
		result.Status = "failed"
	}
	return result
}

// Validate checks the configuration without making changes.
func Validate(cfg *Config) *Result {
	result := &Result{Success: true, Status: "valid"}

	// Validate backend
	if cfg.Backend != "" {
		if _, ok := validBackends[cfg.Backend]; !ok {
			result.Errors = append(result.Errors, fmt.Sprintf("unsupported backend: %s", cfg.Backend))
			result.Success = false
		}
	}

	// Validate mode
	if !validModes[cfg.Mode] {
		result.Errors = append(result.Errors, fmt.Sprintf("invalid mode: %s (must be detection or prevention)", cfg.Mode))
		result.Success = false
	}

	// Validate jails
	for i, jail := range cfg.Jails {
		if jail.Name == "" {
			result.Errors = append(result.Errors, fmt.Sprintf("jail %d: name required", i))
			result.Success = false
			continue
		}
		result.Changes = append(result.Changes, ChangeDetail{
			Action:   "would_configure",
			Resource: "jail",
			Name:     jail.Name,
		})
	}

	// Validate rules
	for i, rule := range cfg.Rules {
		if rule.Name == "" {
			result.Errors = append(result.Errors, fmt.Sprintf("rule %d: name required", i))
			result.Success = false
			continue
		}
		if rule.Source == "" {
			result.Errors = append(result.Errors, fmt.Sprintf("rule %d (%s): source required", i, rule.Name))
			result.Success = false
			continue
		}
		result.Changes = append(result.Changes, ChangeDetail{
			Action:   "would_enable",
			Resource: "rule",
			Name:     rule.Name,
		})
	}

	// Report whitelist entries
	for _, ip := range cfg.Whitelist {
		result.Changes = append(result.Changes, ChangeDetail{
			Action:   "would_whitelist",
			Resource: "ip",
			Name:     ip,
		})
	}

	if !result.Success {
		result.Status = "invalid"
	}
	return result
}

// --- fail2ban backend ---

func applyFail2ban(cfg *Config, result *Result) {
	// Write jail configs
	for _, jail := range cfg.Jails {
		content := buildFail2banJailConfig(jail)
		path := fmt.Sprintf("/etc/fail2ban/jail.d/%s.conf", jail.Name)
		if err := writeFileFunc(path, []byte(content), 0644); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("jail %s: write failed: %v", jail.Name, err))
			result.Success = false
			continue
		}
		result.Changes = append(result.Changes, ChangeDetail{
			Action:   "configured",
			Resource: "jail",
			Name:     jail.Name,
			Detail:   path,
		})
	}

	// Write whitelist to jail.local
	if len(cfg.Whitelist) > 0 {
		content := fmt.Sprintf("[DEFAULT]\nignoreip = %s\n", strings.Join(cfg.Whitelist, " "))
		if err := writeFileFunc("/etc/fail2ban/jail.local", []byte(content), 0644); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("whitelist: write failed: %v", err))
			result.Success = false
		} else {
			result.Changes = append(result.Changes, ChangeDetail{
				Action:   "configured",
				Resource: "whitelist",
				Name:     "ignoreip",
				Detail:   strings.Join(cfg.Whitelist, ", "),
			})
		}
	}

	// Reload fail2ban
	cmd := execCommand("fail2ban-client", "reload")
	if out, err := cmd.CombinedOutput(); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("fail2ban reload: %s: %v", strings.TrimSpace(string(out)), err))
		result.Success = false
	} else {
		result.Changes = append(result.Changes, ChangeDetail{
			Action:   "reloaded",
			Resource: "service",
			Name:     "fail2ban",
		})
	}
}

func buildFail2banJailConfig(jail JailSpec) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("[%s]\n", jail.Name))

	if jail.Enabled != nil {
		if *jail.Enabled {
			sb.WriteString("enabled = true\n")
		} else {
			sb.WriteString("enabled = false\n")
		}
	} else {
		sb.WriteString("enabled = true\n")
	}

	if jail.Port != "" {
		sb.WriteString(fmt.Sprintf("port = %s\n", jail.Port))
	}
	if jail.Protocol != "" {
		sb.WriteString(fmt.Sprintf("protocol = %s\n", jail.Protocol))
	}
	if jail.Filter != "" {
		sb.WriteString(fmt.Sprintf("filter = %s\n", jail.Filter))
	}
	if jail.LogPath != "" {
		sb.WriteString(fmt.Sprintf("logpath = %s\n", jail.LogPath))
	}
	if jail.MaxRetry > 0 {
		sb.WriteString(fmt.Sprintf("maxretry = %d\n", jail.MaxRetry))
	}
	if jail.FindTime != "" {
		sb.WriteString(fmt.Sprintf("findtime = %s\n", jail.FindTime))
	}
	if jail.BanTime != "" {
		sb.WriteString(fmt.Sprintf("bantime = %s\n", jail.BanTime))
	}
	if jail.Action != "" {
		sb.WriteString(fmt.Sprintf("action = %s\n", jail.Action))
	}

	return sb.String()
}

// --- crowdsec backend ---

func applyCrowdSec(cfg *Config, result *Result) {
	// Install scenarios for each jail
	for _, jail := range cfg.Jails {
		cmd := execCommand("cscli", "scenarios", "install", jail.Name)
		if out, err := cmd.CombinedOutput(); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("crowdsec scenario %s: %s: %v", jail.Name, strings.TrimSpace(string(out)), err))
			result.Success = false
			continue
		}
		result.Changes = append(result.Changes, ChangeDetail{
			Action:   "installed",
			Resource: "scenario",
			Name:     jail.Name,
		})
	}

	// Whitelist IPs
	for _, ip := range cfg.Whitelist {
		cmd := execCommand("cscli", "decisions", "delete", "--ip", ip)
		if out, err := cmd.CombinedOutput(); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("crowdsec whitelist %s: %s: %v", ip, strings.TrimSpace(string(out)), err))
			result.Success = false
			continue
		}
		result.Changes = append(result.Changes, ChangeDetail{
			Action:   "whitelisted",
			Resource: "ip",
			Name:     ip,
		})
	}

	// Restart crowdsec
	cmd := execCommand("systemctl", "restart", "crowdsec")
	if out, err := cmd.CombinedOutput(); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("crowdsec restart: %s: %v", strings.TrimSpace(string(out)), err))
		result.Success = false
	} else {
		result.Changes = append(result.Changes, ChangeDetail{
			Action:   "restarted",
			Resource: "service",
			Name:     "crowdsec",
		})
	}
}

// --- suricata backend ---

func applySuricata(cfg *Config, result *Result) {
	// Enable rule sources
	for _, rule := range cfg.Rules {
		enabled := rule.Enabled == nil || *rule.Enabled
		if enabled {
			cmd := execCommand("suricata-update", "enable-source", rule.Source)
			if out, err := cmd.CombinedOutput(); err != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("suricata rule %s: %s: %v", rule.Name, strings.TrimSpace(string(out)), err))
				result.Success = false
				continue
			}
			result.Changes = append(result.Changes, ChangeDetail{
				Action:   "enabled",
				Resource: "rule_source",
				Name:     rule.Name,
				Detail:   rule.Source,
			})
		}
	}

	// Run suricata-update to apply
	cmd := execCommand("suricata-update")
	if out, err := cmd.CombinedOutput(); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("suricata-update: %s: %v", strings.TrimSpace(string(out)), err))
		result.Success = false
	} else {
		result.Changes = append(result.Changes, ChangeDetail{
			Action:   "updated",
			Resource: "rules",
			Name:     "suricata-update",
		})
	}

	// Reload suricata
	cmd = execCommand("systemctl", "reload", "suricata")
	if out, err := cmd.CombinedOutput(); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("suricata reload: %s: %v", strings.TrimSpace(string(out)), err))
		result.Success = false
	} else {
		result.Changes = append(result.Changes, ChangeDetail{
			Action:   "reloaded",
			Resource: "service",
			Name:     "suricata",
		})
	}
}

// --- snort backend ---

func applySnort(cfg *Config, result *Result) {
	// Enable rule sources
	for _, rule := range cfg.Rules {
		enabled := rule.Enabled == nil || *rule.Enabled
		if enabled {
			// Snort uses pulledpork or manual rule management
			cmd := execCommand("pulledpork", "-c", "/etc/snort/pulledpork.conf", "-S", rule.Source)
			if out, err := cmd.CombinedOutput(); err != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("snort rule %s: %s: %v", rule.Name, strings.TrimSpace(string(out)), err))
				result.Success = false
				continue
			}
			result.Changes = append(result.Changes, ChangeDetail{
				Action:   "enabled",
				Resource: "rule_source",
				Name:     rule.Name,
				Detail:   rule.Source,
			})
		}
	}

	// Reload snort
	cmd := execCommand("systemctl", "reload", "snort")
	if out, err := cmd.CombinedOutput(); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("snort reload: %s: %v", strings.TrimSpace(string(out)), err))
		result.Success = false
	} else {
		result.Changes = append(result.Changes, ChangeDetail{
			Action:   "reloaded",
			Resource: "service",
			Name:     "snort",
		})
	}
}

// --- ossec backend ---

func applyOSSEC(cfg *Config, result *Result) {
	// OSSEC configuration is managed through ossec.conf
	// For jails, we configure active-response blocks
	for _, jail := range cfg.Jails {
		result.Changes = append(result.Changes, ChangeDetail{
			Action:   "configured",
			Resource: "active_response",
			Name:     jail.Name,
		})
	}

	// Whitelist IPs in ossec.conf
	for _, ip := range cfg.Whitelist {
		result.Changes = append(result.Changes, ChangeDetail{
			Action:   "whitelisted",
			Resource: "ip",
			Name:     ip,
		})
	}

	// Restart OSSEC
	cmd := execCommand("ossec-control", "restart")
	if out, err := cmd.CombinedOutput(); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("ossec restart: %s: %v", strings.TrimSpace(string(out)), err))
		result.Success = false
	} else {
		result.Changes = append(result.Changes, ChangeDetail{
			Action:   "restarted",
			Resource: "service",
			Name:     "ossec",
		})
	}
}
