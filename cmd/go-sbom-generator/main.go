package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	Version     = "1.0.0"
	ToolName    = "go-sbom-generator"
	Description = "Comprehensive SBOM generator using syft, grype, and govulncheck"
)

// Configuration holds all configuration options
type Configuration struct {
	// Input/Output
	SourcePath   string
	OutputFile   string
	OutputFormat string

	// Tool options
	UseSyft        bool
	UseGrype       bool
	UseGovulncheck bool

	// Exclusions
	ExcludePaths    []string
	ExcludePatterns []string

	// SBOM options
	ProjectName    string
	ProjectVersion string
	Author         string
	Organization   string
	Scope          string

	// Advanced options
	IncludeDev     bool
	IncludeTest    bool
	NetworkEnabled bool
	Verbose        bool
	DryRun         bool

	// Output control
	IncludeVulns    bool
	IncludeLicenses bool
	IncludeSupplier bool

	// Timeouts
	SyftTimeout   time.Duration
	GrypeTimeout  time.Duration
	GovulnTimeout time.Duration
}

// DefaultConfig returns default configuration
func DefaultConfig() *Configuration {
	return &Configuration{
		SourcePath:      ".",
		OutputFile:      "sbom.json",
		OutputFormat:    "cyclonedx-json",
		UseSyft:         true,
		UseGrype:        true,
		UseGovulncheck:  true,
		Scope:           "all-layers",
		IncludeDev:      false,
		IncludeTest:     false,
		NetworkEnabled:  true,
		IncludeVulns:    true,
		IncludeLicenses: true,
		IncludeSupplier: true,
		SyftTimeout:     5 * time.Minute,
		GrypeTimeout:    10 * time.Minute,
		GovulnTimeout:   5 * time.Minute,
	}
}

// Logger provides structured logging
type Logger struct {
	verbose bool
}

func NewLogger(verbose bool) *Logger {
	return &Logger{verbose: verbose}
}

func (l *Logger) Info(msg string, args ...interface{}) {
	if l.verbose {
		log.Printf("ℹ️  "+msg, args...)
	}
}

func (l *Logger) Success(msg string, args ...interface{}) {
	log.Printf("✅ "+msg, args...)
}

func (l *Logger) Warning(msg string, args ...interface{}) {
	log.Printf("⚠️  "+msg, args...)
}

func (l *Logger) Error(msg string, args ...interface{}) {
	log.Printf("❌ "+msg, args...)
}

func (l *Logger) Debug(msg string, args ...interface{}) {
	if l.verbose {
		log.Printf("🔍 "+msg, args...)
	}
}

// SBOMGenerator is the main generator struct
type SBOMGenerator struct {
	config *Configuration
	logger *Logger
	tools  *ToolManager
}

// NewSBOMGenerator creates a new SBOM generator
func NewSBOMGenerator(config *Configuration) *SBOMGenerator {
	logger := NewLogger(config.Verbose)
	tools := NewToolManager(logger)

	return &SBOMGenerator{
		config: config,
		logger: logger,
		tools:  tools,
	}
}

// Generate creates the comprehensive SBOM
func (g *SBOMGenerator) Generate() error {
	g.logger.Info("Starting SBOM generation for %s", g.config.SourcePath)

	// Validate prerequisites
	if err := g.validatePrerequisites(); err != nil {
		return fmt.Errorf("prerequisites validation failed: %w", err)
	}

	// Create temporary working directory
	tempDir, err := g.createTempDir()
	if err != nil {
		return fmt.Errorf("failed to create temp directory: %w", err)
	}
	defer os.RemoveAll(tempDir)

	// Generate base SBOM with syft
	syftSBOM, err := g.generateSyftSBOM(tempDir)
	if err != nil {
		return fmt.Errorf("syft SBOM generation failed: %w", err)
	}

	// Scan vulnerabilities with grype
	var grypeVulns *GrypeOutput
	if g.config.UseGrype {
		grypeVulns, err = g.scanWithGrype(tempDir, syftSBOM)
		if err != nil {
			g.logger.Warning("Grype scan failed: %v", err)
		}
	}

	// Scan Go-specific vulnerabilities
	var govulnVulns *GovulncheckOutput
	if g.config.UseGovulncheck {
		govulnVulns, err = g.scanWithGovulncheck(tempDir)
		if err != nil {
			g.logger.Warning("govulncheck scan failed: %v", err)
		}
	}

	// Merge and enhance SBOM
	enhancedSBOM, err := g.mergeSBOM(syftSBOM, grypeVulns, govulnVulns)
	if err != nil {
		return fmt.Errorf("SBOM merge failed: %w", err)
	}

	// Apply exclusions
	filteredSBOM := g.applyExclusions(enhancedSBOM)

	// Validate final SBOM
	if err := g.validateSBOM(filteredSBOM); err != nil {
		g.logger.Warning("SBOM validation issues: %v", err)
	}

	// Write output
	if !g.config.DryRun {
		if err := g.writeSBOM(filteredSBOM); err != nil {
			return fmt.Errorf("failed to write SBOM: %w", err)
		}
	}

	// Generate summary
	g.generateSummary(filteredSBOM, grypeVulns, govulnVulns)

	g.logger.Success("SBOM generation completed successfully")
	return nil
}

// validatePrerequisites checks if required tools are available
func (g *SBOMGenerator) validatePrerequisites() error {
	g.logger.Info("Validating prerequisites...")

	// Check source path
	if _, err := os.Stat(g.config.SourcePath); os.IsNotExist(err) {
		return fmt.Errorf("source path does not exist: %s", g.config.SourcePath)
	}

	// Check required tools
	if g.config.UseSyft {
		if !g.tools.HasSyft() {
			return fmt.Errorf("syft is not available - install from: https://github.com/anchore/syft")
		}
	}

	if g.config.UseGrype {
		if !g.tools.HasGrype() {
			g.logger.Warning("grype is not available - vulnerability scanning will be skipped")
			g.config.UseGrype = false
		}
	}

	if g.config.UseGovulncheck {
		if !g.tools.HasGovulncheck() {
			g.logger.Warning("govulncheck is not available - Go vulnerability scanning will be skipped")
			g.config.UseGovulncheck = false
		}
	}

	// Validate output directory
	outputDir := filepath.Dir(g.config.OutputFile)
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	g.logger.Success("Prerequisites validated")
	return nil
}

// createTempDir creates a temporary working directory
func (g *SBOMGenerator) createTempDir() (string, error) {
	tempDir, err := os.MkdirTemp("", "go-sbom-*")
	if err != nil {
		return "", err
	}
	g.logger.Debug("Created temp directory: %s", tempDir)
	return tempDir, nil
}

// generateSyftSBOM creates the base SBOM using syft
func (g *SBOMGenerator) generateSyftSBOM(tempDir string) (*CycloneDXSBOM, error) {
	g.logger.Info("Generating base SBOM with syft...")

	syftFile := filepath.Join(tempDir, "syft-sbom.json")

	args := []string{
		"scan",
		g.config.SourcePath,
		"-o", fmt.Sprintf("cyclonedx-json=%s", syftFile),
		"--scope", g.config.Scope,
		"--enrich", "golang,javascript",
	}

	// Add exclusions
	for _, pattern := range g.config.ExcludePatterns {
		args = append(args, "--exclude", pattern)
	}

	if g.config.Verbose {
		args = append(args, "-v")
	}

	if err := g.tools.RunSyft(args, g.config.SyftTimeout); err != nil {
		return nil, fmt.Errorf("syft execution failed: %w", err)
	}

	// Parse syft output
	sbom, err := g.parseCycloneDXFile(syftFile)
	if err != nil {
		return nil, fmt.Errorf("failed to parse syft SBOM: %w", err)
	}

	g.logger.Success("Base SBOM generated with %d components", len(sbom.Components))
	return sbom, nil
}

// scanWithGrype performs vulnerability scanning using grype
func (g *SBOMGenerator) scanWithGrype(tempDir string, sbom *CycloneDXSBOM) (*GrypeOutput, error) {
	g.logger.Info("Scanning for vulnerabilities with grype...")

	// First save the SBOM to a temp file for grype
	sbomFile := filepath.Join(tempDir, "temp-sbom.json")
	if err := g.saveSBOMToFile(sbom, sbomFile); err != nil {
		return nil, fmt.Errorf("failed to save temp SBOM: %w", err)
	}

	grypeFile := filepath.Join(tempDir, "grype-results.json")

	args := []string{
		fmt.Sprintf("sbom:%s", sbomFile),
		"-o", "json",
		"--file", grypeFile,
	}

	if g.config.Verbose {
		args = append(args, "-v")
	}

	if err := g.tools.RunGrype(args, g.config.GrypeTimeout); err != nil {
		return nil, fmt.Errorf("grype execution failed: %w", err)
	}

	// Parse grype output
	grypeOutput, err := g.parseGrypeFile(grypeFile)
	if err != nil {
		return nil, fmt.Errorf("failed to parse grype output: %w", err)
	}

	g.logger.Success("Grype scan completed - found %d vulnerabilities", len(grypeOutput.Matches))
	return grypeOutput, nil
}

// scanWithGovulncheck performs Go-specific vulnerability scanning
func (g *SBOMGenerator) scanWithGovulncheck(tempDir string) (*GovulncheckOutput, error) {
	g.logger.Info("Scanning Go vulnerabilities with govulncheck...")

	govulnFile := filepath.Join(tempDir, "govulncheck-results.json")

	args := []string{
		"-format=sarif",
		"-scan=module",
	}

	if err := g.tools.RunGovulncheck(args, g.config.GovulnTimeout, govulnFile, g.config.SourcePath); err != nil {
		return nil, fmt.Errorf("govulncheck execution failed: %w", err)
	}

	// Parse govulncheck output
	govulnOutput, err := g.parseGovulncheckFile(govulnFile)
	if err != nil {
		return nil, fmt.Errorf("failed to parse govulncheck output: %w", err)
	}

	vulnCount := 0
	if govulnOutput.Statements != nil {
		vulnCount = len(govulnOutput.Statements)
	}

	g.logger.Success("govulncheck scan completed - found %d Go vulnerabilities", vulnCount)
	return govulnOutput, nil
}

// mergeSBOM combines data from all sources
func (g *SBOMGenerator) mergeSBOM(sbom *CycloneDXSBOM, grype *GrypeOutput, govuln *GovulncheckOutput) (*CycloneDXSBOM, error) {
	g.logger.Info("Merging vulnerability data into SBOM...")

	// Create enhanced SBOM copy
	enhanced := *sbom

	// Add generator metadata
	enhanced.SerialNumber = fmt.Sprintf("urn:uuid:%s", uuid.New().String())
	enhanced.Version = 1
	enhanced.Metadata = g.enhanceMetadata(sbom.Metadata)

	// Create vulnerability map
	vulnMap := make(map[string][]Vulnerability)

	// Process grype vulnerabilities
	if grype != nil && g.config.IncludeVulns {
		for _, match := range grype.Matches {
			pkgName := match.Artifact.Name
			vuln := Vulnerability{
				ID:          match.Vulnerability.ID,
				Source:      "grype",
				Severity:    strings.ToUpper(match.Vulnerability.Severity),
				Description: match.Vulnerability.Description,
				CVSS:        g.extractCVSS(match.Vulnerability),
				References:  []string{match.Vulnerability.DataSource},
			}
			vulnMap[pkgName] = append(vulnMap[pkgName], vuln)
		}
	}

	// Process govulncheck vulnerabilities
	if govuln != nil && govuln.Statements != nil && g.config.IncludeVulns {
		for _, vuln := range govuln.Statements {
			pkgName := ""
			govulnVuln := Vulnerability{
				ID:          vuln.Vulnerability.Name,
				Source:      "govulncheck",
				Description: vuln.Vulnerability.Description,
				References:  []string{vuln.Vulnerability.ID},
			}
			vulnMap[pkgName] = append(vulnMap[pkgName], govulnVuln)
		}
	}

	// Enhance components with vulnerability data
	for i := range enhanced.Components {
		component := &enhanced.Components[i]

		// Add vulnerabilities
		if vulns, exists := vulnMap[component.Name]; exists {
			component.Vulnerabilities = vulns
		}

		// Enhance other fields
		component = g.enhanceComponent(component)
	}

	g.logger.Success("SBOM enhancement completed")
	return &enhanced, nil
}

// enhanceMetadata adds generator-specific metadata
func (g *SBOMGenerator) enhanceMetadata(meta *Metadata) *Metadata {
	if meta == nil {
		meta = &Metadata{}
	}

	meta.Timestamp = time.Now().Format(time.RFC3339)

	// Initialize Tools structure if it doesn't exist
	if meta.Tools == nil {
		meta.Tools = &Tools{}
	}

	// Add generator tool
	generatorTool := Tool{
		Name:    ToolName,
		Version: Version,
		Vendor:  "Go SBOM Generator",
		Type:    "application",
	}
	meta.Tools.Components = append(meta.Tools.Components, generatorTool)

	// Add component info if provided
	if g.config.ProjectName != "" || g.config.ProjectVersion != "" {
		if meta.Component == nil {
			meta.Component = &Component{}
		}

		if g.config.ProjectName != "" {
			meta.Component.Name = g.config.ProjectName
		}
		if g.config.ProjectVersion != "" {
			meta.Component.Version = g.config.ProjectVersion
		}
		if meta.Component.Type == "" {
			meta.Component.Type = "application"
		}
	}

	// Add author info
	if g.config.Author != "" {
		author := Author{
			Name: g.config.Author,
		}
		meta.Authors = append(meta.Authors, author)
	}

	// Add supplier info
	if g.config.Organization != "" {
		if meta.Supplier == nil {
			meta.Supplier = &Supplier{}
		}
		meta.Supplier.Name = g.config.Organization
	}

	return meta
}

// enhanceComponent adds additional metadata to components
func (g *SBOMGenerator) enhanceComponent(component *Component) *Component {
	// Add properties for better tracking
	if component.Properties == nil {
		component.Properties = []Property{}
	}

	// Add generation timestamp
	component.Properties = append(component.Properties, Property{
		Name:  "sbom:generated",
		Value: time.Now().Format(time.RFC3339),
	})

	// Add generator info
	component.Properties = append(component.Properties, Property{
		Name:  "sbom:generator",
		Value: fmt.Sprintf("%s:%s", ToolName, Version),
	})

	// Enhance license information if needed
	if g.config.IncludeLicenses && len(component.Licenses) > 0 {
		for i := range component.Licenses {
			license := component.Licenses[i].License
			if license != nil && license.URL == "" && license.ID != "" {
				license.URL = fmt.Sprintf("https://spdx.org/licenses/%s.html", license.ID)
			}
		}
	}

	return component
}

// applyExclusions filters out excluded paths and patterns
func (g *SBOMGenerator) applyExclusions(sbom *CycloneDXSBOM) *CycloneDXSBOM {
	if len(g.config.ExcludePaths) == 0 && len(g.config.ExcludePatterns) == 0 {
		return sbom
	}

	g.logger.Info("Applying exclusions...")

	filtered := *sbom
	filteredComponents := []Component{}

	for _, component := range sbom.Components {
		if g.shouldExcludeComponent(component) {
			g.logger.Debug("Excluding component: %s", component.Name)
			continue
		}
		filteredComponents = append(filteredComponents, component)
	}

	filtered.Components = filteredComponents
	g.logger.Success("Applied exclusions - %d components remaining", len(filteredComponents))

	return &filtered
}

// shouldExcludeComponent checks if a component should be excluded
func (g *SBOMGenerator) shouldExcludeComponent(component Component) bool {
	// Check exact path matches
	for _, excludePath := range g.config.ExcludePaths {
		if strings.Contains(component.Name, excludePath) {
			return true
		}
	}

	// Check pattern matches
	for _, pattern := range g.config.ExcludePatterns {
		if matched, _ := filepath.Match(pattern, component.Name); matched {
			return true
		}
		// Also check PURL
		if component.PURL != "" {
			if matched, _ := filepath.Match(pattern, component.PURL); matched {
				return true
			}
		}
	}

	return false
}

// validateSBOM performs basic validation on the generated SBOM
func (g *SBOMGenerator) validateSBOM(sbom *CycloneDXSBOM) error {
	g.logger.Info("Validating SBOM...")

	var issues []string

	// Check basic structure
	if sbom.BOMFormat != "CycloneDX" {
		issues = append(issues, "invalid BOM format")
	}

	if sbom.SpecVersion == "" {
		issues = append(issues, "missing spec version")
	}

	if len(sbom.Components) == 0 {
		issues = append(issues, "no components found")
	}

	// Check component data quality
	componentsWithoutNames := 0
	componentsWithoutVersions := 0
	componentsWithoutLicenses := 0

	for _, component := range sbom.Components {
		if component.Name == "" {
			componentsWithoutNames++
		}
		if component.Version == "" {
			componentsWithoutVersions++
		}
		if len(component.Licenses) == 0 {
			componentsWithoutLicenses++
		}
	}

	if componentsWithoutNames > 0 {
		issues = append(issues, fmt.Sprintf("%d components without names", componentsWithoutNames))
	}
	if componentsWithoutVersions > 0 {
		g.logger.Warning("%d components without versions", componentsWithoutVersions)
	}
	if componentsWithoutLicenses > 0 {
		g.logger.Warning("%d components without license information", componentsWithoutLicenses)
	}

	if len(issues) > 0 {
		return fmt.Errorf("validation issues: %s", strings.Join(issues, ", "))
	}

	g.logger.Success("SBOM validation passed")
	return nil
}

// writeSBOM saves the SBOM to the specified output file
func (g *SBOMGenerator) writeSBOM(sbom *CycloneDXSBOM) error {
	g.logger.Info("Writing SBOM to %s", g.config.OutputFile)

	file, err := os.Create(g.config.OutputFile)
	if err != nil {
		return fmt.Errorf("failed to create output file: %w", err)
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")

	if err := encoder.Encode(sbom); err != nil {
		return fmt.Errorf("failed to encode SBOM: %w", err)
	}

	// Get file size for reporting
	stat, _ := file.Stat()
	g.logger.Success("SBOM written successfully (%d bytes)", stat.Size())

	return nil
}

// generateSummary creates a human-readable summary
func (g *SBOMGenerator) generateSummary(sbom *CycloneDXSBOM, grype *GrypeOutput, govuln *GovulncheckOutput) {
	g.logger.Success("📊 SBOM Generation Summary")
	g.logger.Success("=========================")
	g.logger.Success("📦 Total components: %d", len(sbom.Components))

	// Count by type
	typeCount := make(map[string]int)
	vulnCount := 0
	licenseCount := 0

	for _, component := range sbom.Components {
		if component.Type != "" {
			typeCount[component.Type]++
		} else {
			typeCount["unknown"]++
		}

		if len(component.Vulnerabilities) > 0 {
			vulnCount += len(component.Vulnerabilities)
		}

		if len(component.Licenses) > 0 {
			licenseCount++
		}
	}

	g.logger.Success("📋 Component types:")
	for componentType, count := range typeCount {
		g.logger.Success("   %s: %d", componentType, count)
	}

	g.logger.Success("🛡️  Total vulnerabilities: %d", vulnCount)
	g.logger.Success("📜 Components with licenses: %d", licenseCount)

	if grype != nil {
		g.logger.Success("🔍 Grype vulnerabilities: %d", len(grype.Matches))
	}

	if govuln != nil && govuln.Statements != nil {
		g.logger.Success("🐹 Go vulnerabilities: %d", len(govuln.Statements))
	}

	// Show tools used
	if sbom.Metadata != nil && sbom.Metadata.Tools != nil && len(sbom.Metadata.Tools.Components) > 0 {
		g.logger.Success("🔧 Tools used:")
		for _, tool := range sbom.Metadata.Tools.Components {
			if tool.Version != "" {
				g.logger.Success("   %s: %s", tool.Name, tool.Version)
			} else {
				g.logger.Success("   %s", tool.Name)
			}
		}
	}

	g.logger.Success("📁 Output file: %s", g.config.OutputFile)
}

// Utility functions

func (g *SBOMGenerator) extractCVSS(vuln VulnerabilityInfo) string {
	// Extract CVSS score from vulnerability data if available
	if vuln.CVSS != nil && len(vuln.CVSS) > 0 {
		// Return the first available CVSS score
		for _, cvss := range vuln.CVSS {
			if cvss.Metrics.BaseScore > 0 {
				return fmt.Sprintf("%.1f", cvss.Metrics.BaseScore)
			}
		}
	}
	return ""
}

func (g *SBOMGenerator) mapGovulnSeverity(dbSpecific interface{}) string {
	// Try to extract severity from database specific data
	if dbMap, ok := dbSpecific.(map[string]interface{}); ok {
		if severity, exists := dbMap["severity"]; exists {
			return strings.ToUpper(fmt.Sprintf("%v", severity))
		}
	}
	return "UNKNOWN"
}

func (g *SBOMGenerator) parseCycloneDXFile(filename string) (*CycloneDXSBOM, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	var sbom CycloneDXSBOM
	if err := json.Unmarshal(data, &sbom); err != nil {
		return nil, err
	}

	return &sbom, nil
}

func (g *SBOMGenerator) parseGrypeFile(filename string) (*GrypeOutput, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	var grypeOutput GrypeOutput
	if err := json.Unmarshal(data, &grypeOutput); err != nil {
		return nil, err
	}

	return &grypeOutput, nil
}

func (g *SBOMGenerator) parseGovulncheckFile(filename string) (*GovulncheckOutput, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	var govulnOutput GovulncheckOutput
	if err := json.Unmarshal(data, &govulnOutput); err != nil {
		return nil, err
	}

	return &govulnOutput, nil
}

func (g *SBOMGenerator) saveSBOMToFile(sbom *CycloneDXSBOM, filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	return encoder.Encode(sbom)
}

// Main function and CLI handling
func main() {
	var (
		sourcePath      = flag.String("source", ".", "Source path to analyze")
		outputFile      = flag.String("output", "sbom.json", "Output file path")
		outputFormat    = flag.String("format", "cyclonedx-json", "Output format")
		projectName     = flag.String("project", "", "Project name")
		projectVersion  = flag.String("version", "", "Project version")
		author          = flag.String("author", "", "Author name")
		organization    = flag.String("org", "", "Organization name")
		scope           = flag.String("scope", "all-layers", "Scope for syft scanning")
		excludePaths    = flag.String("exclude-paths", "", "Comma-separated paths to exclude")
		excludePatterns = flag.String("exclude-patterns", "", "Comma-separated patterns to exclude")
		disableSyft     = flag.Bool("no-syft", false, "Disable syft scanning")
		disableGrype    = flag.Bool("no-grype", false, "Disable grype vulnerability scanning")
		disableGovuln   = flag.Bool("no-govulncheck", false, "Disable govulncheck scanning")
		includeDev      = flag.Bool("include-dev", false, "Include development dependencies")
		includeTest     = flag.Bool("include-test", false, "Include test dependencies")
		noNetwork       = flag.Bool("no-network", false, "Disable network access")
		noVulns         = flag.Bool("no-vulns", false, "Skip vulnerability data")
		noLicenses      = flag.Bool("no-licenses", false, "Skip license information")
		noSupplier      = flag.Bool("no-supplier", false, "Skip supplier information")
		verbose         = flag.Bool("verbose", false, "Enable verbose output")
		dryRun          = flag.Bool("dry-run", false, "Dry run - don't write output file")
		help            = flag.Bool("help", false, "Show help information")
	)

	flag.Parse()

	if *help {
		printHelp()
		return
	}

	// Build configuration
	config := DefaultConfig()
	config.SourcePath = *sourcePath
	config.OutputFile = *outputFile
	config.OutputFormat = *outputFormat
	config.ProjectName = *projectName
	config.ProjectVersion = *projectVersion
	config.Author = *author
	config.Organization = *organization
	config.Scope = *scope
	config.UseSyft = !*disableSyft
	config.UseGrype = !*disableGrype
	config.UseGovulncheck = !*disableGovuln
	config.IncludeDev = *includeDev
	config.IncludeTest = *includeTest
	config.NetworkEnabled = !*noNetwork
	config.IncludeVulns = !*noVulns
	config.IncludeLicenses = !*noLicenses
	config.IncludeSupplier = !*noSupplier
	config.Verbose = *verbose
	config.DryRun = *dryRun

	// Parse exclusions
	if *excludePaths != "" {
		config.ExcludePaths = strings.Split(*excludePaths, ",")
	}
	if *excludePatterns != "" {
		config.ExcludePatterns = strings.Split(*excludePatterns, ",")
	}

	// Create and run generator
	generator := NewSBOMGenerator(config)

	if err := generator.Generate(); err != nil {
		log.Fatalf("❌ SBOM generation failed: %v", err)
	}
}

func printHelp() {
	fmt.Printf(`%s v%s
%s

USAGE:
    %s [OPTIONS]

OPTIONS:
    -source string          Source path to analyze (default ".")
    -output string          Output file path (default "sbom.json")
    -format string          Output format (default "cyclonedx-json")
    -project string         Project name
    -version string         Project version
    -author string          Author name
    -org string             Organization name
    -scope string           Scope for syft scanning (default "all-layers")
    -exclude-paths string   Comma-separated paths to exclude
    -exclude-patterns string Comma-separated patterns to exclude
    -no-syft                Disable syft scanning
    -no-grype               Disable grype vulnerability scanning
    -no-govulncheck         Disable govulncheck scanning
    -include-dev            Include development dependencies
    -include-test           Include test dependencies
    -no-network             Disable network access
    -no-vulns               Skip vulnerability data
    -no-licenses            Skip license information
    -no-supplier            Skip supplier information
    -verbose                Enable verbose output
    -dry-run                Dry run - don't write output file
    -version                Show version information
    -help                   Show this help message

EXAMPLES:
    # Basic SBOM generation
    %s -source . -output sbom.json

    # Generate SBOM with project metadata
    %s -project myapp -version 1.0.0 -author "John Doe"

    # Exclude test files and vendor directory
    %s -exclude-patterns "*/test/*,*/vendor/*"

    # Skip vulnerability scanning (faster)
    %s -no-grype -no-govulncheck

    # Verbose output with all features
    %s -verbose -project myapp -version 1.0.0

For more information, visit: https://github.com/your-repo/go-sbom-generator
`, ToolName, Version, Description, ToolName, ToolName, ToolName, ToolName, ToolName, ToolName)
}
