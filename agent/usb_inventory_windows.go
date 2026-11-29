//go:build windows

package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// Use the Windows Storage provider for attachment and capacity. Win32
// DiskDrive and partitions supply optional metadata without opening files.
const usbInventoryPowerShell = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$env:PSModulePath = Join-Path $PSHOME 'Modules'
try {
    Import-Module (Join-Path $PSHOME 'Modules/Storage/Storage.psd1') -ErrorAction Stop
    $disks = @(Get-Disk -ErrorAction Stop | Where-Object { $_.BusType -eq 'USB' } | Select-Object -First 17)
} catch {
    if ($_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.Exception.HResult -eq -2147024891) { exit 3 }
    if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { exit 4 }
    exit 5
}
if ($disks.Count -gt 16) { exit 6 }
$details = @{}
if ($disks.Count) {
    try {
        foreach ($w in @(Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction Stop | Select-Object -First 128)) {
            $details[[uint32]$w.Index] = $w
        }
    } catch { }
}
$rows = @(
    foreach ($p in $disks) {
        $w = $details[[uint32]$p.Number]
        $letters = @()
        try {
            $letters = @(Get-Partition -DiskNumber $p.Number -ErrorAction Stop |
                Where-Object { $_.DriveLetter -cmatch '^[A-Z]$' } | ForEach-Object { [string]$_.DriveLetter } |
                Sort-Object -Unique | Select-Object -First 26)
        } catch { }
        $manufacturer = if ($p.Manufacturer) {[string]$p.Manufacturer} elseif($w) {[string]$w.Manufacturer} else {''}
        $model = if ($p.Model) {[string]$p.Model} elseif($w) {[string]$w.Model} else {[string]$p.FriendlyName}
        [pscustomobject]@{
            UniqueID=[string]$p.UniqueId; Serial=[string]$p.SerialNumber; InterfacePath=[string]$p.Path;
            Name=[string]$p.FriendlyName; Manufacturer=$manufacturer; Model=$model;
            Bytes=[uint64]$p.Size; DriveLetters=$letters
        }
    }
)
ConvertTo-Json -InputObject $rows -Depth 4 -Compress
`

func readNativeUSBInventory(ctx context.Context) ([]nativeUSBDevice, error) {
	directory, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var encoded []byte
	for _, code := range utf16.Encode([]rune(usbInventoryPowerShell)) {
		encoded = binary.LittleEndian.AppendUint16(encoded, code)
	}
	command := exec.CommandContext(ctx, filepath.Join(directory, "WindowsPowerShell", "v1.0", "powershell.exe"),
		"-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(encoded))
	stdout := &limitedCommandBuffer{limit: 64 << 10}
	stderr := &limitedCommandBuffer{limit: 8 << 10}
	command.Stdout, command.Stderr = stdout, stderr
	if err := runCollectorCommand(command); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			switch exit.ExitCode() {
			case 3:
				return nil, errCollectorDenied
			case 4:
				return nil, errCollectorMissing
			}
		}
		return nil, errors.New("Windows USB inventory query failed")
	}
	if stdout.exceeded || stderr.exceeded {
		return nil, errors.New("Windows USB inventory exceeded its output bounds")
	}
	var rows []nativeUSBDevice
	if err := json.Unmarshal(stdout.Bytes(), &rows); err != nil || rows == nil || len(rows) > maxUSBDevices {
		return nil, errors.New("Windows USB inventory returned invalid data")
	}
	return rows, nil
}
