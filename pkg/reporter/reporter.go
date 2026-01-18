package reporter

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go/service/cloudtrail/cloudtrailiface"
	"github.com/example/cloud-trail-analyzer/pkg/models"
)

// SecurityReport represents a security analysis report
type SecurityReport struct {
	GeneratedAt time.Time              `json:"generated_at"`
	TotalEvents int                   `json:"total_events"`
	HighRisk    []models.CloudTrailEvent `json:"high_risk_events"`
	MediumRisk  []models.CloudTrailEvent `json:"medium_risk_events"`
	Summary     SummaryStats          `json:"summary"`
}

// SummaryStats contains statistical information about events
type SummaryStats struct {
	UsersByActivity map[string]int `json:"users_by_activity"`
	ResourcesByType map[string]int `json:"resources_by_type"`
	ApiCallCount    map[string]int `json:"api_call_count"`
}

// Reporter handles security report generation
type Reporter struct {
	cloudTrailAPI cloudtrailiface.CloudTrailAPI
}

// NewReporter creates a new reporter instance
func NewReporter(api cloudtrailiface.CloudTrailAPI) *Reporter {
	return &Reporter{
		cloudTrailAPI: api,
	}
}

// GenerateSecurityReport analyzes events and generates a security report
func (r *Reporter) GenerateSecurityReport(events []models.CloudTrailEvent) (*SecurityReport, error) {
	report := &SecurityReport{
		GeneratedAt: time.Now(),
		TotalEvents: len(events),
		HighRisk:    []models.CloudTrailEvent{},
		MediumRisk:  []models.CloudTrailEvent{},
		Summary: SummaryStats{
			UsersByActivity: make(map[string]int),
			ResourcesByType: make(map[string]int),
			ApiCallCount:    make(map[string]int),
		},
	}

	for _, event := range events {
		// Count stats
		report.Summary.UsersByActivity[event.Username]++
		report.Summary.ApiCallCount[event.EventName]++

		// Basic risk assessment
		if isHighRiskEvent(event) {
			report.HighRisk = append(report.HighRisk, event)
		} else if isMediumRiskEvent(event) {
			report.MediumRisk = append(report.MediumRisk, event)
		}
	}

	return report, nil
}

// isHighRiskEvent determines if an event is high risk
func isHighRiskEvent(event models.CloudTrailEvent) bool {
	highRiskActions := []string{
		"DeleteUser", "DeleteGroup", "DeleteRole",
		"AttachUserPolicy", "AttachGroupPolicy", "AttachRolePolicy",
		"DetachUserPolicy", "DetachGroupPolicy", "DetachRolePolicy",
		"PutUserPolicy", "PutGroupPolicy", "PutRolePolicy",
		"UpdateAssumeRolePolicy", "UpdateLoginProfile",
	}

	for _, action := range highRiskActions {
		if event.EventName == action {
			return true
		}
	}
	return false
}

// isMediumRiskEvent determines if an event is medium risk
func isMediumRiskEvent(event models.CloudTrailEvent) bool {
	mediumRiskActions := []string{
		"CreateAccessKey", "UpdateAccessKey", "DeleteAccessKey",
		"CreateLoginProfile", "UpdateLoginProfile", "DeleteLoginProfile",
		"ChangePassword", "EnableMFADevice", "DeactivateMFADevice",
		"PutBucketAcl", "PutBucketPolicy", "PutObject",
	}

	for _, action := range mediumRiskActions {
		if event.EventName == action {
			return true
		}
	}
	return false
}

// PrintReport prints the security report to stdout
func (r *Reporter) PrintReport(report *SecurityReport) {
	fmt.Printf("CloudTrail Security Report\n")
	fmt.Printf("Generated at: %s\n", report.GeneratedAt.Format(time.RFC3339))
	fmt.Printf("Total Events: %d\n", report.TotalEvents)
	fmt.Printf("High Risk Events: %d\n", len(report.HighRisk))
	fmt.Printf("Medium Risk Events: %d\n", len(report.MediumRisk))
	fmt.Println()

	fmt.Println("Top Users by Activity:")
	for user, count := range report.Summary.UsersByActivity {
		fmt.Printf("  %s: %d events\n", user, count)
	}
}