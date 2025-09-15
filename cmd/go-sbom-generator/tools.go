package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// ToolManager handles external tool execution
type ToolManager struct {
	logger *Logger
}

// NewToolManager creates a new tool manager
func NewToolManager(logger *Logger) *ToolManager {
	return &ToolManager{
		logger: logger,
	}
}

// HasSyft checks if syft is available
func (tm *ToolManager) HasSyft() bool {
	return tm.hasCommand("syft")
}

// HasGrype checks if grype is available
func (tm *ToolManager) HasGrype() bool {
	return tm.hasCommand("grype")
}

// HasGovulncheck checks if govulncheck is available
func (tm *ToolManager) HasGovulncheck() bool {
	return tm.hasCommand("govulncheck")
}

// hasCommand checks if a command is available in PATH
func (tm *ToolManager) hasCommand(command string) bool {
	_, err := exec.LookPath(command)
	return err == nil
}

// RunSyft executes syft with the given arguments
func (tm *ToolManager) RunSyft(args []string, timeout time.Duration) error {
	tm.logger.Debug("Running syft with args: %v", args)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "syft", args...)

	// Set environment variables for better syft operation
	cmd.Env = append(os.Environ(),
		"SYFT_CHECK_FOR_APP_UPDATE=false", // Disable update checks
		// "SYFT_LOG_QUIET=true",             // Reduce log noise unless verbose
	)

	output, err := cmd.CombinedOutput()

	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("syft execution timed out after %v", timeout)
	}

	if err != nil {
		tm.logger.Error("syft execution failed: %v", err)
		tm.logger.Debug("syft output: %s", string(output))
		return fmt.Errorf("syft failed: %w", err)
	}

	tm.logger.Debug("syft completed successfully")
	return nil
}

// RunGrype executes grype with the given arguments
func (tm *ToolManager) RunGrype(args []string, timeout time.Duration) error {
	tm.logger.Debug("Running grype with args: %v", args)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "grype", args...)

	// Set environment variables for grype
	cmd.Env = append(os.Environ(),
		"GRYPE_CHECK_FOR_APP_UPDATE=false", // Disable update checks
		"GRYPE_LOG_QUIET=true",             // Reduce log noise
	)

	output, err := cmd.CombinedOutput()

	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("grype execution timed out after %v", timeout)
	}

	if err != nil {
		// Grype returns non-zero exit code when vulnerabilities are found
		// Check if it's actually an error or just vulnerabilities found
		if strings.Contains(string(output), "matches found") ||
			strings.Contains(string(output), "vulnerabilities found") {
			tm.logger.Debug("grype completed with vulnerabilities found")
			return nil
		}

		tm.logger.Error("grype execution failed: %v", err)
		tm.logger.Debug("grype output: %s", string(output))
		return fmt.Errorf("grype failed: %w", err)
	}

	tm.logger.Debug("grype completed successfully")
	return nil
}

// RunGovulncheck executes govulncheck with the given arguments
func (tm *ToolManager) RunGovulncheck(args []string, timeout time.Duration, writeFile string, workDir string) error {
	tm.logger.Debug("Running govulncheck with args: %v in directory: %s", args, workDir)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "govulncheck", args...)
	cmd.Dir = workDir

	// Set environment variables for govulncheck
	cmd.Env = append(os.Environ(),
		"GOPROXY=https://proxy.golang.org,direct", // Ensure proper Go proxy
		"GOSUMDB=sum.golang.org",                  // Checksum database
	)

	output, err := cmd.CombinedOutput()

	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("govulncheck execution timed out after %v", timeout)
	}

	if err != nil {
		// govulncheck returns non-zero exit code when vulnerabilities are found
		// Check if it's actually an error or just vulnerabilities found
		exitError, ok := err.(*exec.ExitError)
		if ok && exitError.ExitCode() == 3 {
			// Exit code 3 means vulnerabilities were found
			tm.logger.Debug("govulncheck completed with vulnerabilities found")
			return nil
		}

		tm.logger.Error("govulncheck execution failed: %v", err)
		tm.logger.Debug("govulncheck output: %s", string(output))
		return fmt.Errorf("govulncheck failed: %w", err)
	}

	if err := os.WriteFile(writeFile, output, 0777); err != nil {
		return err
	}

	tm.logger.Debug("govulncheck completed successfully")
	return nil
}

// GetSyftVersion returns the version of syft
func (tm *ToolManager) GetSyftVersion() (string, error) {
	return tm.getToolVersion("syft")
}

// GetGrypeVersion returns the version of grype
func (tm *ToolManager) GetGrypeVersion() (string, error) {
	return tm.getToolVersion("grype")
}

// GetGovulncheckVersion returns the version of govulncheck
func (tm *ToolManager) GetGovulncheckVersion() (string, error) {
	return tm.getToolVersion("govulncheck")
}

// getToolVersion gets the version of a tool
func (tm *ToolManager) getToolVersion(toolName string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var cmd *exec.Cmd
	switch toolName {
	case "govulncheck":
		cmd = exec.CommandContext(ctx, toolName, "-version")
	default:
		cmd = exec.CommandContext(ctx, toolName, "version")
	}

	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to get %s version: %w", toolName, err)
	}

	version := strings.TrimSpace(string(output))
	return version, nil
}

// ValidateTools checks all tools and returns their versions
func (tm *ToolManager) ValidateTools() (*ToolValidation, error) {
	validation := &ToolValidation{}

	// Check syft
	if tm.HasSyft() {
		version, err := tm.GetSyftVersion()
		if err != nil {
			tm.logger.Warning("Failed to get syft version: %v", err)
			validation.Syft = ToolInfo{Available: true, Version: "unknown"}
		} else {
			validation.Syft = ToolInfo{Available: true, Version: version}
		}
	} else {
		validation.Syft = ToolInfo{Available: false}
	}

	// Check grype
	if tm.HasGrype() {
		version, err := tm.GetGrypeVersion()
		if err != nil {
			tm.logger.Warning("Failed to get grype version: %v", err)
			validation.Grype = ToolInfo{Available: true, Version: "unknown"}
		} else {
			validation.Grype = ToolInfo{Available: true, Version: version}
		}
	} else {
		validation.Grype = ToolInfo{Available: false}
	}

	// Check govulncheck
	if tm.HasGovulncheck() {
		version, err := tm.GetGovulncheckVersion()
		if err != nil {
			tm.logger.Warning("Failed to get govulncheck version: %v", err)
			validation.Govulncheck = ToolInfo{Available: true, Version: "unknown"}
		} else {
			validation.Govulncheck = ToolInfo{Available: true, Version: version}
		}
	} else {
		validation.Govulncheck = ToolInfo{Available: false}
	}

	return validation, nil
}

// InstallTools provides instructions for installing missing tools
func (tm *ToolManager) InstallTools() *InstallInstructions {
	instructions := &InstallInstructions{}

	if !tm.HasSyft() {
		instructions.Syft = []string{
			"# Install syft",
			"curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin",
			"# Or with Homebrew:",
			"brew install syft",
		}
	}

	if !tm.HasGrype() {
		instructions.Grype = []string{
			"# Install grype",
			"curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin",
			"# Or with Homebrew:",
			"brew install grype",
		}
	}

	if !tm.HasGovulncheck() {
		instructions.Govulncheck = []string{
			"# Install govulncheck",
			"go install golang.org/x/vuln/cmd/govulncheck@latest",
		}
	}

	return instructions
}

// RunCommand executes a generic command with timeout
func (tm *ToolManager) RunCommand(name string, args []string, timeout time.Duration, workDir string) ([]byte, error) {
	tm.logger.Debug("Running command: %s %v", name, args)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	if workDir != "" {
		cmd.Dir = workDir
	}

	output, err := cmd.CombinedOutput()

	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("command %s timed out after %v", name, timeout)
	}

	if err != nil {
		tm.logger.Debug("Command %s failed: %v, output: %s", name, err, string(output))
		return output, fmt.Errorf("command %s failed: %w", name, err)
	}

	return output, nil
}

// ToolValidation holds validation results for all tools
type ToolValidation struct {
	Syft        ToolInfo `json:"syft"`
	Grype       ToolInfo `json:"grype"`
	Govulncheck ToolInfo `json:"govulncheck"`
}

// ToolInfo holds information about a tool
type ToolInfo struct {
	Available bool   `json:"available"`
	Version   string `json:"version,omitempty"`
	Error     string `json:"error,omitempty"`
}

// InstallInstructions provides installation commands for missing tools
type InstallInstructions struct {
	Syft        []string `json:"syft,omitempty"`
	Grype       []string `json:"grype,omitempty"`
	Govulncheck []string `json:"govulncheck,omitempty"`
}

// PrintValidation prints tool validation results
func (tv *ToolValidation) PrintValidation(logger *Logger) {
	logger.Success("Tool Validation Results:")
	logger.Success("========================")

	if tv.Syft.Available {
		logger.Success("✅ syft: %s", tv.Syft.Version)
	} else {
		logger.Error("❌ syft: Not available")
	}

	if tv.Grype.Available {
		logger.Success("✅ grype: %s", tv.Grype.Version)
	} else {
		logger.Warning("⚠️  grype: Not available (vulnerability scanning will be skipped)")
	}

	if tv.Govulncheck.Available {
		logger.Success("✅ govulncheck: %s", tv.Govulncheck.Version)
	} else {
		logger.Warning("⚠️  govulncheck: Not available (Go vulnerability scanning will be skipped)")
	}
}

// PrintInstallInstructions prints installation instructions for missing tools
func (ii *InstallInstructions) PrintInstallInstructions(logger *Logger) {
	hasInstructions := len(ii.Syft) > 0 || len(ii.Grype) > 0 || len(ii.Govulncheck) > 0

	if !hasInstructions {
		return
	}

	logger.Info("Installation Instructions:")
	logger.Info("=========================")

	if len(ii.Syft) > 0 {
		logger.Info("")
		for _, instruction := range ii.Syft {
			logger.Info(instruction)
		}
	}

	if len(ii.Grype) > 0 {
		logger.Info("")
		for _, instruction := range ii.Grype {
			logger.Info(instruction)
		}
	}

	if len(ii.Govulncheck) > 0 {
		logger.Info("")
		for _, instruction := range ii.Govulncheck {
			logger.Info(instruction)
		}
	}
}

// CheckPrerequisites validates all prerequisites and provides guidance
func (tm *ToolManager) CheckPrerequisites() error {
	validation, err := tm.ValidateTools()
	if err != nil {
		return fmt.Errorf("failed to validate tools: %w", err)
	}

	validation.PrintValidation(tm.logger)

	// Check for critical missing tools
	if !validation.Syft.Available {
		instructions := tm.InstallTools()
		instructions.PrintInstallInstructions(tm.logger)
		return fmt.Errorf("syft is required but not available")
	}

	// Warn about optional tools
	missingOptionalTools := []string{}
	if !validation.Grype.Available {
		missingOptionalTools = append(missingOptionalTools, "grype")
	}
	if !validation.Govulncheck.Available {
		missingOptionalTools = append(missingOptionalTools, "govulncheck")
	}

	if len(missingOptionalTools) > 0 {
		tm.logger.Warning("Optional tools not available: %s", strings.Join(missingOptionalTools, ", "))
		tm.logger.Info("These tools provide additional vulnerability scanning capabilities.")
		instructions := tm.InstallTools()
		instructions.PrintInstallInstructions(tm.logger)
	}

	return nil
}
