//go:build linux || darwin

package service

import (
	"encoding/xml"
	"fmt"
	"strings"
)

// The path is a separate field. Splitting argv on whitespace would truncate
// executables installed in a directory with spaces in its name.
func systemdExecutable(output string) (string, error) {
	fields, ok := strings.CutPrefix(strings.TrimSpace(output), "ExecStart={ path=")
	path, rest, found := strings.Cut(fields, " ; argv[]=")
	if !ok || !found || path == "" || strings.Contains(fields, "\n") || strings.Contains(rest, " ; argv[]=") {
		return "", fmt.Errorf("cannot identify a single ExecStart executable for %s", Name)
	}

	return path, nil
}

// The installer emits an XML plist. An explicit Program takes precedence over
// the first ProgramArguments entry if an administrator has added one.
func launchdExecutable(raw []byte) (string, error) {
	var job struct {
		XMLName xml.Name `xml:"plist"`
		Dict    struct {
			Entries []struct {
				XMLName xml.Name
				Text    string   `xml:",chardata"`
				Strings []string `xml:"string"`
			} `xml:",any"`
		} `xml:"dict"`
	}
	if err := xml.Unmarshal(raw, &job); err != nil {
		return "", fmt.Errorf("reading launchd definition: %w", err)
	}

	var label, program, firstArgument string
	entries := job.Dict.Entries
	for i := 0; i < len(entries); i += 2 {
		if entries[i].XMLName.Local != "key" || i+1 == len(entries) {
			return "", fmt.Errorf("invalid launchd definition for %s", Label)
		}
		key, value := entries[i], entries[i+1]
		switch key.Text {
		case "Label":
			label = value.Text
		case "Program":
			program = value.Text
		case "ProgramArguments":
			if len(value.Strings) > 0 {
				firstArgument = value.Strings[0]
			}
		}
	}
	if program == "" {
		program = firstArgument
	}
	if label != Label || program == "" {
		return "", fmt.Errorf("cannot identify the executable for %s", Label)
	}

	return program, nil
}
