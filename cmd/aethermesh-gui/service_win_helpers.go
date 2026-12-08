package main

import "strings"

func isWindowsSchtasksRunning(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "running") || strings.Contains(output, "正在运行")
}

// escapePowerShellDoubleQuoted escapes backticks, double quotes, and variable
// sigils so an inner script string can be safely passed inside a PowerShell
// double-quoted literal without premature variable expansion or quote breaking.
func escapePowerShellDoubleQuoted(s string) string {
	r := strings.NewReplacer(
		"`", "``",
		`"`, "`\"",
		"$", "`$",
	)
	return r.Replace(s)
}
