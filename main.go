package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AlecAivazis/survey/v2"
	"github.com/schollz/progressbar/v3"
)

// ─────────────────────────────────────────────
//  Constants & global state
// ─────────────────────────────────────────────

const (
	appVersion        = "2.0.0"
	bannerReadTimeout = 600 * time.Millisecond
	bannerBufferSize  = 2048
	udpTimeout        = 1 * time.Second
)

var portaGoASCII = "" +
	"    _    __  __ ___ _   _     ____   ___  __  __  ___  _   _ \n" +
	"   / \\  |  \\/  |_ _| \\ | |   |  _ \\ / _ \\|  \\/  |/ _ \\| \\ | |\n" +
	"  / _ \\ | |\\/| || ||  \\| |   | | | | | | | |\\/| | | | |  \\| |\n" +
	" / ___ \\| |  | || || |\\  |   | |_| | |_| | |  | | |_| | |\\  |\n" +
	"/_/   \\_\\_|  |_|___|_| \\_|   |____/ \\___/|_|  |_|\\___/|_| \\_|\n" +
	"         PortaGo Scanner v" + appVersion + " - https://github.com/aminDamon\n"

// wellKnownPorts maps port numbers to common service names.
var wellKnownPorts = map[int]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
	53: "DNS", 80: "HTTP", 110: "POP3", 111: "RPC",
	135: "MSRPC", 139: "NetBIOS", 143: "IMAP", 194: "IRC",
	443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP-Submission",
	993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1433: "MSSQL",
	1521: "Oracle", 1723: "PPTP", 2049: "NFS", 3306: "MySQL",
	3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
	6443: "K8s-API", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
	8888: "Jupyter", 9200: "Elasticsearch", 9300: "Elasticsearch-Node",
	27017: "MongoDB", 27018: "MongoDB-Shard",
}

// riskLevel classifies open ports by potential security risk.
var highRiskPorts = map[int]bool{
	21: true, 23: true, 135: true, 139: true,
	445: true, 1433: true, 1521: true, 3389: true,
	5900: true, 27017: true,
}

var mediumRiskPorts = map[int]bool{
	22: true, 25: true, 53: true, 110: true, 143: true,
	3306: true, 5432: true, 6379: true, 9200: true,
}

// ─────────────────────────────────────────────
//  Data structures
// ─────────────────────────────────────────────

// config holds validated CLI input for a scan run.
type config struct {
	target       string
	startPort    int
	endPort      int
	concurrency  int
	timeout      time.Duration
	outputFormat string // "table", "json", "csv"
	scanMode     string // "tcp", "udp", "both"
	retries      int
	serviceProbe bool
	osDetect     bool
	saveReport   bool
	reportPath   string
	verboseMode  bool
}

// ScanResult represents a completed scan of a single port.
type ScanResult struct {
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`
	State       string `json:"state"`
	ServiceName string `json:"service"`
	Banner      string `json:"banner,omitempty"`
	Risk        string `json:"risk,omitempty"`
	Latency     string `json:"latency,omitempty"`
}

// ScanReport is the top-level JSON/report container.
type ScanReport struct {
	Target      string       `json:"target"`
	ResolvedIP  string       `json:"resolved_ip"`
	StartedAt   string       `json:"started_at"`
	CompletedAt string       `json:"completed_at"`
	Duration    string       `json:"duration"`
	PortRange   string       `json:"port_range"`
	TotalPorts  int          `json:"total_ports"`
	OpenCount   int          `json:"open_count"`
	Results     []ScanResult `json:"results"`
	OSGuess     string       `json:"os_guess,omitempty"`
	RiskSummary RiskSummary  `json:"risk_summary"`
}

// RiskSummary groups open ports by risk level.
type RiskSummary struct {
	High   []int `json:"high_risk_ports"`
	Medium []int `json:"medium_risk_ports"`
	Low    []int `json:"low_risk_ports"`
}

// workerJob is a unit of work sent to goroutine workers.
type workerJob struct {
	port     int
	protocol string
}

// ─────────────────────────────────────────────
//  Validation helpers
// ─────────────────────────────────────────────

func validateConfig(cfg config) error {
	if cfg.target == "" {
		return fmt.Errorf("target is required")
	}
	if cfg.startPort < 1 || cfg.startPort > 65535 {
		return fmt.Errorf("start port must be between 1 and 65535")
	}
	if cfg.endPort < 1 || cfg.endPort > 65535 {
		return fmt.Errorf("end port must be between 1 and 65535")
	}
	if cfg.startPort > cfg.endPort {
		return fmt.Errorf("start port cannot be greater than end port")
	}
	if cfg.concurrency < 1 {
		return fmt.Errorf("concurrency must be at least 1")
	}
	if cfg.timeout <= 0 {
		return fmt.Errorf("timeout must be greater than 0")
	}
	return nil
}

func validatePortInput(value interface{}) error {
	raw, ok := value.(string)
	if !ok {
		return fmt.Errorf("invalid port")
	}
	port, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid port number")
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}
	return nil
}

func validatePositiveIntInput(value interface{}) error {
	raw, ok := value.(string)
	if !ok {
		return fmt.Errorf("invalid number")
	}
	num, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid number")
	}
	if num < 1 {
		return fmt.Errorf("must be at least 1")
	}
	return nil
}

// ─────────────────────────────────────────────
//  Interactive Prompt
// ─────────────────────────────────────────────

func interactivePrompt() (config, error) {
	target := ""
	profile := ""
	startPort := 1
	endPort := 1024
	concurrencyInput := "200"
	outputFormat := "table"
	scanMode := "tcp"
	verboseMode := false
	serviceProbe := true
	osDetect := false
	saveReport := false
	retries := 1

	// ── Target
	err := survey.AskOne(
		&survey.Input{Message: "Target IP or hostname to scan:"},
		&target,
		survey.WithValidator(survey.Required),
	)
	if err != nil {
		return config{}, err
	}

	// ── Scan profile
	err = survey.AskOne(
		&survey.Select{
			Message: "Select Scan Profile:",
			Options: []string{
				"Fast     (1-1024)",
				"Full     (1-65535)",
				"Custom Range",
				"Top 100  (Common ports)",
			},
		},
		&profile,
		survey.WithValidator(survey.Required),
	)
	if err != nil {
		return config{}, err
	}

	switch {
	case strings.HasPrefix(profile, "Full"):
		startPort, endPort = 1, 65535
	case strings.HasPrefix(profile, "Top 100"):
		startPort, endPort = 1, 1024
	case strings.HasPrefix(profile, "Custom"):
		for {
			startRaw, endRaw := "", ""
			if err = survey.AskOne(
				&survey.Input{Message: "Start Port:"},
				&startRaw,
				survey.WithValidator(validatePortInput),
			); err != nil {
				return config{}, err
			}
			if err = survey.AskOne(
				&survey.Input{Message: "End Port:"},
				&endRaw,
				survey.WithValidator(validatePortInput),
			); err != nil {
				return config{}, err
			}
			startPort, _ = strconv.Atoi(strings.TrimSpace(startRaw))
			endPort, _ = strconv.Atoi(strings.TrimSpace(endRaw))
			if startPort <= endPort {
				break
			}
			fmt.Println("⚠  Start Port must be ≤ End Port. Try again.")
		}
	}

	// ── Scan protocol
	err = survey.AskOne(
		&survey.Select{
			Message: "Protocol:",
			Options: []string{"TCP only", "UDP only", "TCP + UDP"},
			Default: "TCP only",
		},
		&scanMode,
	)
	if err != nil {
		return config{}, err
	}
	switch scanMode {
	case "TCP only":
		scanMode = "tcp"
	case "UDP only":
		scanMode = "udp"
	default:
		scanMode = "both"
	}

	// ── Concurrency
	err = survey.AskOne(
		&survey.Input{Message: "Concurrency level:", Default: "200"},
		&concurrencyInput,
		survey.WithValidator(validatePositiveIntInput),
	)
	if err != nil {
		return config{}, err
	}
	concurrency, _ := strconv.Atoi(strings.TrimSpace(concurrencyInput))

	// ── Service probe & OS detect
	err = survey.AskOne(&survey.Confirm{Message: "Enable banner/service probing?", Default: true}, &serviceProbe)
	if err != nil {
		return config{}, err
	}

	err = survey.AskOne(&survey.Confirm{Message: "Enable OS fingerprinting (heuristic)?", Default: false}, &osDetect)
	if err != nil {
		return config{}, err
	}

	// ── Verbose
	err = survey.AskOne(&survey.Confirm{Message: "Verbose output (show closed ports)?", Default: false}, &verboseMode)
	if err != nil {
		return config{}, err
	}

	// ── Output format
	err = survey.AskOne(
		&survey.Select{
			Message: "Output format:",
			Options: []string{"Table (terminal)", "JSON file", "CSV file"},
			Default: "Table (terminal)",
		},
		&outputFormat,
	)
	if err != nil {
		return config{}, err
	}
	switch outputFormat {
	case "JSON file":
		outputFormat = "json"
	case "CSV file":
		outputFormat = "csv"
	default:
		outputFormat = "table"
	}

	// ── Save report
	err = survey.AskOne(&survey.Confirm{Message: "Save full scan report to file?", Default: false}, &saveReport)
	if err != nil {
		return config{}, err
	}

	reportPath := ""
	if saveReport {
		err = survey.AskOne(
			&survey.Input{Message: "Report filename:", Default: "portago_report.json"},
			&reportPath,
		)
		if err != nil {
			return config{}, err
		}
		if reportPath == "" {
			reportPath = "portago_report.json"
		}
	}

	cfg := config{
		target:       strings.TrimSpace(target),
		startPort:    startPort,
		endPort:      endPort,
		concurrency:  concurrency,
		timeout:      500 * time.Millisecond,
		outputFormat: outputFormat,
		scanMode:     scanMode,
		retries:      retries,
		serviceProbe: serviceProbe,
		osDetect:     osDetect,
		saveReport:   saveReport,
		reportPath:   reportPath,
		verboseMode:  verboseMode,
	}

	if err := validateConfig(cfg); err != nil {
		return config{}, err
	}
	return cfg, nil
}

// ─────────────────────────────────────────────
//  Banner grabbing
// ─────────────────────────────────────────────

func grabBanner(conn net.Conn) string {
	buf := make([]byte, bannerBufferSize)

	_ = conn.SetReadDeadline(time.Now().Add(bannerReadTimeout))
	n, err := conn.Read(buf)
	if n > 0 {
		return cleanBanner(buf[:n])
	}
	if err != nil {
		// Fallback: send HTTP HEAD
		_ = conn.SetWriteDeadline(time.Now().Add(bannerReadTimeout))
		if _, we := conn.Write([]byte("HEAD / HTTP/1.0\r\nHost: portago\r\n\r\n")); we != nil {
			return ""
		}
		_ = conn.SetReadDeadline(time.Now().Add(bannerReadTimeout))
		n, _ = conn.Read(buf)
		if n > 0 {
			return cleanBanner(buf[:n])
		}
	}
	return ""
}

func cleanBanner(input []byte) string {
	s := strings.TrimSpace(string(input))
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	// Truncate very long banners
	if len(s) > 120 {
		s = s[:120] + "…"
	}
	return strings.TrimSpace(s)
}

// ─────────────────────────────────────────────
//  Service name resolution
// ─────────────────────────────────────────────

func resolveServiceName(port int, banner string) string {
	if name, ok := wellKnownPorts[port]; ok {
		return name
	}
	// Heuristic banner detection
	bannerLow := strings.ToLower(banner)
	switch {
	case strings.Contains(bannerLow, "ssh"):
		return "SSH"
	case strings.Contains(bannerLow, "ftp"):
		return "FTP"
	case strings.Contains(bannerLow, "smtp"):
		return "SMTP"
	case strings.Contains(bannerLow, "http"):
		return "HTTP"
	case strings.Contains(bannerLow, "imap"):
		return "IMAP"
	case strings.Contains(bannerLow, "pop3"):
		return "POP3"
	}
	return "Unknown"
}

// ─────────────────────────────────────────────
//  Risk classification
// ─────────────────────────────────────────────

func classifyRisk(port int) string {
	if highRiskPorts[port] {
		return "HIGH"
	}
	if mediumRiskPorts[port] {
		return "MEDIUM"
	}
	return "LOW"
}

// ─────────────────────────────────────────────
//  OS Fingerprinting (heuristic)
// ─────────────────────────────────────────────

func guessOS(results []ScanResult) string {
	portSet := map[int]bool{}
	for _, r := range results {
		if r.State == "Open" && r.Protocol == "tcp" {
			portSet[r.Port] = true
		}
	}
	switch {
	case portSet[3389] && portSet[445] && portSet[135]:
		return "Windows (likely Server / Desktop)"
	case portSet[22] && portSet[80] && !portSet[445]:
		return "Linux/Unix (likely web server)"
	case portSet[548] || portSet[5000]:
		return "macOS / Apple device"
	case portSet[23]:
		return "Network device / Embedded Linux"
	case portSet[9100]:
		return "Printer / Network peripheral"
	default:
		return "Unknown"
	}
}

// ─────────────────────────────────────────────
//  DNS Resolution helper
// ─────────────────────────────────────────────

func resolveTarget(target string) string {
	if ip := net.ParseIP(target); ip != nil {
		return ip.String()
	}
	addrs, err := net.LookupHost(target)
	if err != nil || len(addrs) == 0 {
		return "unresolved"
	}
	return addrs[0]
}

// ─────────────────────────────────────────────
//  Terminal helpers
// ─────────────────────────────────────────────

func isTerminal() bool {
	info, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func colorize(line, code string) string {
	if !isTerminal() {
		return line
	}
	return code + line + "\033[0m"
}

func colorizeRisk(risk string) string {
	switch risk {
	case "HIGH":
		return colorize("HIGH  ", "\033[31m")
	case "MEDIUM":
		return colorize("MEDIUM", "\033[33m")
	default:
		return colorize("LOW   ", "\033[32m")
	}
}

func riskBadge(risk string) string {
	switch risk {
	case "HIGH":
		return colorize("[!!!]", "\033[31;1m")
	case "MEDIUM":
		return colorize("[!]  ", "\033[33;1m")
	default:
		return colorize("[i]  ", "\033[32m")
	}
}

// ─────────────────────────────────────────────
//  TCP scan
// ─────────────────────────────────────────────

func scanTCP(target string, port int, timeout time.Duration, retries int, serviceProbe bool) ScanResult {
	address := fmt.Sprintf("%s:%d", target, port)
	var conn net.Conn
	var err error
	start := time.Now()

	for attempt := 0; attempt <= retries; attempt++ {
		conn, err = net.DialTimeout("tcp", address, timeout)
		if err == nil {
			break
		}
	}
	latency := time.Since(start).Round(time.Millisecond).String()

	if err != nil {
		return ScanResult{
			Port:     port,
			Protocol: "tcp",
			State:    "Closed",
			Latency:  latency,
		}
	}
	defer conn.Close()

	banner := ""
	if serviceProbe {
		banner = grabBanner(conn)
	}
	serviceName := resolveServiceName(port, banner)

	return ScanResult{
		Port:        port,
		Protocol:    "tcp",
		State:       "Open",
		ServiceName: serviceName,
		Banner:      banner,
		Risk:        classifyRisk(port),
		Latency:     latency,
	}
}

// ─────────────────────────────────────────────
//  UDP scan (heuristic / ICMP-unreachable)
// ─────────────────────────────────────────────

func scanUDP(target string, port int) ScanResult {
	address := fmt.Sprintf("%s:%d", target, port)
	conn, err := net.DialTimeout("udp", address, udpTimeout)
	if err != nil {
		return ScanResult{Port: port, Protocol: "udp", State: "Closed"}
	}
	defer conn.Close()

	// Send a generic probe
	_ = conn.SetDeadline(time.Now().Add(udpTimeout))
	_, _ = conn.Write([]byte("\x00"))

	buf := make([]byte, 512)
	n, readErr := conn.Read(buf)

	state := "Open|Filtered"
	if n > 0 && readErr == nil {
		state = "Open"
	}

	return ScanResult{
		Port:        port,
		Protocol:    "udp",
		State:       state,
		ServiceName: resolveServiceName(port, ""),
		Risk:        classifyRisk(port),
	}
}

// ─────────────────────────────────────────────
//  Rendering helpers
// ─────────────────────────────────────────────

func renderOpenLine(bar *progressbar.ProgressBar, result ScanResult) {
	if bar != nil {
		bar.Clear()
	}
	badge := riskBadge(result.Risk)
	proto := strings.ToUpper(result.Protocol)
	line := fmt.Sprintf("%s Port %5d/%-4s  %-15s  %-7s  %s",
		badge, result.Port, proto, result.ServiceName, result.Latency, result.Banner)
	fmt.Println(colorize(line, "\033[32m"))
}

func renderClosedLine(bar *progressbar.ProgressBar, result ScanResult) {
	if bar != nil {
		bar.Clear()
	}
	line := fmt.Sprintf("    Port %5d/%-4s  CLOSED", result.Port, strings.ToUpper(result.Protocol))
	fmt.Println(colorize(line, "\033[90m"))
}

// ─────────────────────────────────────────────
//  Output: rich terminal summary table
// ─────────────────────────────────────────────

func renderSummaryTable(results []ScanResult, elapsed time.Duration, target, resolvedIP string) {
	open := filterOpen(results)
	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })

	sep := strings.Repeat("─", 90)
	fmt.Println()
	fmt.Println(colorize(sep, "\033[36m"))
	fmt.Println(colorize(fmt.Sprintf("  SCAN REPORT — Target: %s  (%s)", target, resolvedIP), "\033[36;1m"))
	fmt.Println(colorize(sep, "\033[36m"))
	fmt.Printf("  %-7s  %-8s  %-16s  %-6s  %-6s  %s\n",
		"PORT", "PROTO", "SERVICE", "RISK", "LATENCY", "BANNER")
	fmt.Println(colorize(strings.Repeat("─", 90), "\033[90m"))

	for _, r := range open {
		risk := colorizeRisk(r.Risk)
		banner := r.Banner
		if len(banner) > 40 {
			banner = banner[:40] + "…"
		}
		fmt.Printf("  %-7d  %-8s  %-16s  %s  %-6s  %s\n",
			r.Port, strings.ToUpper(r.Protocol), r.ServiceName, risk, r.Latency, banner)
	}

	fmt.Println(colorize(sep, "\033[36m"))
	fmt.Printf("  Open ports: %s   |   Total scanned: %d   |   Duration: %s\n",
		colorize(strconv.Itoa(len(open)), "\033[32;1m"),
		len(results),
		elapsed.Round(time.Millisecond),
	)
	fmt.Println(colorize(sep, "\033[36m"))

	printRiskSummary(open)
}

func printRiskSummary(open []ScanResult) {
	high, medium, low := []int{}, []int{}, []int{}
	for _, r := range open {
		switch r.Risk {
		case "HIGH":
			high = append(high, r.Port)
		case "MEDIUM":
			medium = append(medium, r.Port)
		default:
			low = append(low, r.Port)
		}
	}
	fmt.Println()
	fmt.Println(colorize("  RISK SUMMARY", "\033[1m"))
	if len(high) > 0 {
		fmt.Printf("  %s Ports: %s\n", colorize("HIGH  ", "\033[31;1m"), portsToString(high))
	}
	if len(medium) > 0 {
		fmt.Printf("  %s Ports: %s\n", colorize("MEDIUM", "\033[33;1m"), portsToString(medium))
	}
	if len(low) > 0 {
		fmt.Printf("  %s  Ports: %s\n", colorize("LOW", "\033[32m"), portsToString(low))
	}
	if len(high)+len(medium)+len(low) == 0 {
		fmt.Println("  No open ports found.")
	}
	fmt.Println()
}

func portsToString(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ", ")
}

// ─────────────────────────────────────────────
//  Output: JSON
// ─────────────────────────────────────────────

func writeJSONOutput(report ScanReport, path string) error {
	payload, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, payload, 0644)
}

// ─────────────────────────────────────────────
//  Output: CSV
// ─────────────────────────────────────────────

func writeCSVOutput(results []ScanResult, path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	w := csv.NewWriter(f)
	defer w.Flush()

	_ = w.Write([]string{"Port", "Protocol", "State", "Service", "Risk", "Latency", "Banner"})
	for _, r := range results {
		_ = w.Write([]string{
			strconv.Itoa(r.Port),
			r.Protocol,
			r.State,
			r.ServiceName,
			r.Risk,
			r.Latency,
			r.Banner,
		})
	}
	return nil
}

// ─────────────────────────────────────────────
//  Helpers
// ─────────────────────────────────────────────

func filterOpen(results []ScanResult) []ScanResult {
	out := make([]ScanResult, 0)
	for _, r := range results {
		if r.State == "Open" || r.State == "Open|Filtered" {
			out = append(out, r)
		}
	}
	return out
}

func buildRiskSummary(open []ScanResult) RiskSummary {
	rs := RiskSummary{}
	for _, r := range open {
		switch r.Risk {
		case "HIGH":
			rs.High = append(rs.High, r.Port)
		case "MEDIUM":
			rs.Medium = append(rs.Medium, r.Port)
		default:
			rs.Low = append(rs.Low, r.Port)
		}
	}
	return rs
}

func buildReport(cfg config, resolvedIP string, start time.Time, results []ScanResult) ScanReport {
	open := filterOpen(results)
	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })

	osGuess := ""
	if cfg.osDetect {
		osGuess = guessOS(results)
	}

	return ScanReport{
		Target:      cfg.target,
		ResolvedIP:  resolvedIP,
		StartedAt:   start.Format(time.RFC3339),
		CompletedAt: time.Now().Format(time.RFC3339),
		Duration:    time.Since(start).Round(time.Millisecond).String(),
		PortRange:   fmt.Sprintf("%d-%d", cfg.startPort, cfg.endPort),
		TotalPorts:  len(results),
		OpenCount:   len(open),
		Results:     open,
		OSGuess:     osGuess,
		RiskSummary: buildRiskSummary(open),
	}
}

// ─────────────────────────────────────────────
//  Progress bar factory
// ─────────────────────────────────────────────

func newProgressBar(total int) *progressbar.ProgressBar {
	return progressbar.NewOptions(
		total,
		progressbar.OptionSetDescription("Scanning "),
		progressbar.OptionSetWriter(os.Stdout),
		progressbar.OptionSetWidth(40),
		progressbar.OptionShowCount(),
		progressbar.OptionThrottle(65*time.Millisecond),
		progressbar.OptionClearOnFinish(),
		progressbar.OptionSetRenderBlankState(true),
		progressbar.OptionFullWidth(),
		progressbar.OptionSetElapsedTime(true),
		progressbar.OptionSetPredictTime(true),
		progressbar.OptionShowElapsedTimeOnFinish(),
		progressbar.OptionUseANSICodes(true),
	)
}

// ─────────────────────────────────────────────
//  Main scan orchestrator
// ─────────────────────────────────────────────

func runScan(ctx context.Context, cfg config) ([]ScanResult, error) {
	total := cfg.endPort - cfg.startPort + 1
	if cfg.scanMode == "both" {
		total *= 2
	}

	jobs := make(chan workerJob, cfg.concurrency*2)
	results := make(chan ScanResult, cfg.concurrency*2)
	allResults := make([]ScanResult, 0, total)

	var wg sync.WaitGroup

	// Launch Unified Workers
	for i := 0; i < cfg.concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case job, ok := <-jobs:
					if !ok {
						return
					}
					var res ScanResult
					if job.protocol == "udp" {
						res = scanUDP(cfg.target, job.port)
					} else {
						res = scanTCP(cfg.target, job.port, cfg.timeout, cfg.retries, cfg.serviceProbe)
					}

					select {
					case results <- res:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}

	// Feed jobs
	go func() {
		defer close(jobs)
		for port := cfg.startPort; port <= cfg.endPort; port++ {
			select {
			case <-ctx.Done():
				return
			default:
			}
			if cfg.scanMode == "tcp" || cfg.scanMode == "both" {
				jobs <- workerJob{port: port, protocol: "tcp"}
			}
			if cfg.scanMode == "udp" || cfg.scanMode == "both" {
				jobs <- workerJob{port: port, protocol: "udp"}
			}
		}
	}()

	// Close results when workers done
	go func() {
		wg.Wait()
		close(results)
	}()

	// Progress bar (table mode only)
	var bar *progressbar.ProgressBar
	if cfg.outputFormat == "table" {
		bar = newProgressBar(total)
	}

	// Collect results
	for r := range results {
		allResults = append(allResults, r)
		if cfg.outputFormat == "table" {
			if r.State == "Open" || r.State == "Open|Filtered" {
				renderOpenLine(bar, r)
			} else if cfg.verboseMode {
				renderClosedLine(bar, r)
			}
			if bar != nil {
				_ = bar.Add(1)
			}
		}
	}

	return allResults, nil
}

// ─────────────────────────────────────────────
//  Entry point
// ─────────────────────────────────────────────

func main() {
	// Print banner
	if isTerminal() {
		fmt.Println(colorize(portaGoASCII, "\033[36m"))
		fmt.Println(colorize("  Created by Amin Damon | https://github.com/aminDamon", "\033[33m"))
		fmt.Println(colorize("  Use responsibly. Scanning without permission is illegal.\n", "\033[90m"))
	}

	// Handle Ctrl+C gracefully
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Println(colorize("\n\n  [!] Interrupted — stopping scan gracefully...", "\033[33m"))
		cancel()
	}()

	// Collect config
	cfg, err := interactivePrompt()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Input error: %v\n", err)
		os.Exit(2)
	}

	// Resolve target
	resolvedIP := resolveTarget(cfg.target)
	fmt.Printf("\n  Target: %s  →  %s\n\n",
		colorize(cfg.target, "\033[1m"),
		colorize(resolvedIP, "\033[36m"),
	)

	startTime := time.Now()

	// Run scan
	results, err := runScan(ctx, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Scan error: %v\n", err)
		os.Exit(1)
	}

	elapsed := time.Since(startTime)

	// OS Fingerprint
	if cfg.osDetect {
		guess := guessOS(results)
		fmt.Println(colorize(fmt.Sprintf("\n  OS Guess: %s", guess), "\033[35m"))
	}

	// Output
	open := filterOpen(results)
	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })

	switch cfg.outputFormat {
	case "json":
		report := buildReport(cfg, resolvedIP, startTime, results)
		path := "portago_result.json"
		if err := writeJSONOutput(report, path); err != nil {
			fmt.Fprintf(os.Stderr, "JSON write error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("  JSON results saved → %s\n", colorize(path, "\033[32;1m"))

	case "csv":
		path := "portago_result.csv"
		if err := writeCSVOutput(open, path); err != nil {
			fmt.Fprintf(os.Stderr, "CSV write error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("  CSV results saved → %s\n", colorize(path, "\033[32;1m"))

	default:
		renderSummaryTable(results, elapsed, cfg.target, resolvedIP)
	}

	// Save full report if requested
	if cfg.saveReport {
		report := buildReport(cfg, resolvedIP, startTime, results)
		if err := writeJSONOutput(report, cfg.reportPath); err != nil {
			fmt.Fprintf(os.Stderr, "Report write error: %v\n", err)
		} else {
			fmt.Printf("  Full report saved   → %s\n", colorize(cfg.reportPath, "\033[32;1m"))
		}
	}

	fmt.Printf("  Done. Scanned %d ports in %s\n\n",
		len(results), elapsed.Round(time.Millisecond))
}