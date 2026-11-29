package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const (
	defenderChannel       = "Microsoft-Windows-Windows Defender/Operational"
	powerShellChannel     = "Microsoft-Windows-PowerShell/Operational"
	powerShellCoreChannel = "PowerShellCore/Operational"
)

type eventKind struct {
	category string
	name     string
}

var securityKinds = map[int]eventKind{
	4624: {"authentication", "successful_logon"}, 4625: {"authentication", "failed_logon"},
	4634: {"authentication", "logoff"}, 4647: {"authentication", "user_logoff"}, 4648: {"authentication", "explicit_credential_logon"},
	4672: {"privilege", "special_privilege"}, 4704: {"privilege", "user_right_assigned"}, 4705: {"privilege", "user_right_removed"},
	4720: {"account", "account_created"}, 4722: {"account", "account_enabled"}, 4725: {"account", "account_disabled"},
	4726: {"account", "account_deleted"}, 4732: {"account", "local_group_member_added"},
	4733: {"account", "local_group_member_removed"}, 4740: {"account", "account_locked"},
	6416: {"device", "device_recognized"}, 6419: {"device", "device_disable_requested"}, 6420: {"device", "device_disabled"},
	6421: {"device", "device_enable_requested"}, 6422: {"device", "device_enabled"},
	4688: {"process", "process_created"}, 4689: {"process", "process_exited"},
	5156: {"network", "connection_permitted"}, 5157: {"network", "connection_blocked"},
	1102: {"system", "audit_log_cleared"}, 4719: {"system", "audit_policy_changed"},
	4697: {"system", "service_installed"}, 4698: {"system", "scheduled_task_created"},
	4699: {"system", "scheduled_task_deleted"}, 4702: {"system", "scheduled_task_updated"},
}

var channelKinds = map[string]map[int]eventKind{
	securityEventChannel:  securityKinds,
	"System":              {7045: {"system", "service_installed"}},
	powerShellChannel:     {4103: {"script", "powershell_module_activity"}, 4104: {"script", "powershell_script_block"}},
	powerShellCoreChannel: {4103: {"script", "powershell_module_activity"}, 4104: {"script", "powershell_script_block"}},
	defenderChannel: {
		1116: {"defender", "defender_threat_detected"}, 1117: {"defender", "defender_action_taken"},
		1118: {"defender", "defender_action_failed"}, 5001: {"defender", "defender_protection_disabled"},
		5007: {"defender", "defender_configuration_changed"},
	},
}

var (
	boundedLabel = regexp.MustCompile("^[A-Za-z0-9_. -]{1,80}$")
	threatLabel  = regexp.MustCompile("^[A-Za-z0-9_. :/!@+-]{1,100}$")
	deviceCode   = regexp.MustCompile("(?i)VID_([0-9a-f]{4}).{0,24}PID_([0-9a-f]{4})")
	tokenLabel   = regexp.MustCompile("^(Se[A-Za-z]{1,60}(Privilege|Right)|%%[0-9]{1,8})$")
)

func protectedIdentifier(key, domain, value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || value == "-" || len(value) > 512 {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte("secrust:av2:" + domain + ":" + value))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func executableName(value string) string {
	value = strings.Trim(strings.TrimSpace(value), "\"")
	if i := strings.LastIndexAny(value, "\\/"); i >= 0 {
		value = value[i+1:]
	}
	if !boundedLabel.MatchString(value) || !strings.HasSuffix(strings.ToLower(value), ".exe") {
		return ""
	}
	return strings.ToLower(value)
}

// V2 emits only named, bounded fields. Free-form commands, task XML, full
// paths, script text, serial numbers, and Defender resources never leave it.
func collectorDetails(kind eventKind, id int, data map[string]string, pid string, cfg CollectorConfig, key string) (map[string]any, bool) {
	out := map[string]any{"category": kind.category}
	put := func(name, value string) {
		if value != "" && value != "-" {
			out[name] = value
		}
	}
	first := func(keys ...string) string {
		for _, name := range keys {
			if value := data[name]; value != "" && value != "-" {
				return value
			}
		}
		return ""
	}
	number := func(name, value string, limit uint64) {
		base := 10
		if strings.HasPrefix(strings.ToLower(value), "0x") {
			value, base = value[2:], 16
		}
		if n, err := strconv.ParseUint(value, base, 32); err == nil && n <= limit {
			out[name] = n
		}
	}
	address := func(name, value string) {
		ip, err := netip.ParseAddr(value)
		if err != nil || ip.Zone() != "" {
			return
		}
		ip = ip.Unmap()
		if cfg.AddressMode != "off" {
			bits := 48
			if ip.Is4() {
				bits = 24
			}
			put(name, netip.PrefixFrom(ip, bits).Masked().String())
		}
	}
	switch kind.category {
	case "authentication", "privilege", "account":
		subject := first("TargetUserName", "TargetUserSid", "TargetSid", "SubjectUserName", "SubjectUserSid")
		if domain := first("TargetDomainName", "SubjectDomainName"); domain != "" && subject != "" {
			subject = domain + "\\" + subject
		}
		if cfg.AccountMode != "off" {
			put("account_id", protectedIdentifier(key, "account", subject))
		}
		number("logon_type", data["LogonType"], 255)
		number("status_code", data["Status"], 1<<32-1)
		number("substatus_code", data["SubStatus"], 1<<32-1)
		address("source_network", data["IpAddress"])
		put("workstation_id", protectedIdentifier(key, "workstation", first("WorkstationName", "CallerComputerName")))
		if cfg.AccountMode != "off" {
			if id == 4732 || id == 4733 {
				put("group_id", protectedIdentifier(key, "group", first("TargetSid", "TargetUserName")))
				put("member_id", protectedIdentifier(key, "account", first("MemberSid", "MemberName")))
			}
		}
		switch id {
		case 4624:
			put("result", "success")
		case 4625:
			put("result", "failure")
		}
		privileges := strings.Fields(first("PrivilegeList", "PrivilegeName", "UserRight"))
		count := 0
		for _, name := range privileges {
			if tokenLabel.MatchString(name) {
				count++
				if count == 1 {
					put("privilege", name)
				}
			}
			if count == 32 {
				break
			}
		}
		if count > 0 {
			out["privilege_count"] = count
		}
	case "device":
		device := first("DeviceId", "DeviceInstanceId")
		put("device_id", protectedIdentifier(key, "device", device))
		if code := deviceCode.FindStringSubmatch(device); len(code) == 3 {
			put("vendor_id", strings.ToLower(code[1]))
			put("product_id", strings.ToLower(code[2]))
		}
		class := strings.ToLower(first("ClassName", "Class"))
		device = strings.ToUpper(device)
		switch {
		case strings.HasPrefix(device, "USBSTOR\\") || strings.HasPrefix(device, "USB\\") && class == "diskdrive":
			put("device_class", "usb_storage")
		case class == "keyboard" || class == "mouse" || class == "bluetooth":
			put("device_class", class)
		case strings.HasPrefix(device, "USB\\"):
			put("device_class", "usb_peripheral")
		default:
			put("device_class", "other")
		}
	case "process":
		image := first("NewProcessName", "ProcessName")
		name, parent := executableName(image), executableName(first("ParentProcessName", "CreatorProcessName"))
		put("process", name)
		put("parent_process", parent)
		if id == 4688 {
			number("process_id", data["NewProcessId"], 1<<32-1)
			number("parent_id", first("CreatorProcessId", "ProcessId"), 1<<32-1)
		} else {
			number("process_id", data["ProcessId"], 1<<32-1)
		}
		number("exit_status", data["Status"], 1<<32-1)
		if cfg.AccountMode != "off" {
			put("account_id", protectedIdentifier(key, "account", first("TargetUserSid", "SubjectUserSid", "SubjectUserName")))
		}
		if label := first("TokenElevationType"); tokenLabel.MatchString(label) {
			put("elevation", label)
		}
		image = strings.ToLower(strings.ReplaceAll(image, "/", "\\"))
		if strings.Contains(image, "\\appdata\\local\\temp\\") || strings.Contains(image, "\\windows\\temp\\") {
			put("location", "temporary")
		} else if strings.Contains(image, "\\users\\") {
			put("location", "user_profile")
		}
		if id == 4688 && (parent == "winword.exe" || parent == "excel.exe" || parent == "powerpnt.exe") &&
			(name == "powershell.exe" || name == "pwsh.exe" || name == "cmd.exe") {
			put("indicator", "office_child_interpreter")
		}
	case "script":
		put("script_id", protectedIdentifier(key, "script", data["ScriptBlockId"]))
		number("process_id", pid, 1<<32-1)
		number("fragment", data["MessageNumber"], 4096)
		number("fragment_total", data["MessageTotal"], 4096)
		value := first("ScriptBlockText", "Payload")
		if len(value) > 8192 {
			value = value[:8192]
		}
		if cfg.ScriptIndicators && strings.Contains(strings.ToLower(value), "-encodedcommand") {
			put("indicator", "encoded_command_flag")
		}
	case "network":
		if cfg.NetworkBlockedOnly && id == 5156 || isLocalFlow(data["SourceAddress"], data["DestAddress"]) {
			return nil, false
		}
		address("source_network", data["SourceAddress"])
		address("destination_network", data["DestAddress"])
		number("source_port", data["SourcePort"], 65535)
		number("destination_port", data["DestPort"], 65535)
		number("protocol", data["Protocol"], 255)
		put("process", executableName(data["Application"]))
		number("process_id", first("ProcessID", "ProcessId"), 1<<32-1)
		switch data["Direction"] {
		case "%%14592":
			put("direction", "inbound")
		case "%%14593":
			put("direction", "outbound")
			put("destination_policy", matchDestination(cfg.DestinationPolicies, data["DestAddress"], data["DestPort"]))
		}
		if id == 5156 {
			put("result", "permitted")
		} else {
			put("result", "blocked")
		}
	case "defender":
		if name := first("Threat Name", "ThreatName"); threatLabel.MatchString(name) {
			put("threat_name", name)
		}
		number("threat_severity", first("Severity ID", "SeverityID"), 255)
		number("action_code", first("Action ID", "ActionID"), 65535)
		put("resource_id", protectedIdentifier(key, "resource", first("Path", "Resources")))
		switch id {
		case 1116:
			put("result", "detected")
		case 1117:
			put("result", "action_taken")
		case 1118:
			put("result", "action_failed")
		case 5001:
			put("result", "protection_disabled")
		case 5007:
			put("result", "configuration_changed")
		}
	case "system":
		put("service_id", protectedIdentifier(key, "service", first("ServiceName", "param1")))
		put("task_id", protectedIdentifier(key, "task", data["TaskName"]))
	}
	return out, true
}

func isLocalFlow(values ...string) bool {
	for _, value := range values {
		addr, err := netip.ParseAddr(value)
		if err == nil && addr.Unmap().IsLoopback() {
			return true
		}
	}
	return false
}
