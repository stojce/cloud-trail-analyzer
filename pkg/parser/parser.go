package parser

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/aws/aws-sdk-go/service/cloudtrail"
	"cloud-trail-analyzer/pkg/models"
)

// Parser handles parsing of CloudTrail log files
type Parser struct {
	errorLog io.Writer
}

// NewParser creates a new instance of Parser
func NewParser(errorLog io.Writer) *Parser {
	if errorLog == nil {
		errorLog = os.Stderr
	}
	return &Parser{errorLog: errorLog}
}

// ParseLogFile reads and parses a CloudTrail log file
func (p *Parser) ParseLogFile(filePath string) ([]models.CloudTrailEvent, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to open file %s: %w", filePath, err)
	}
	defer file.Close()

	decoder := json.NewDecoder(file)
	var events []models.CloudTrailEvent

	// Check if the file contains an array of events
	token, err := decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("failed to read first token: %w", err)
	}

	if delim, ok := token.(json.Delim); !ok || delim != '[' {
		return nil, fmt.Errorf("expected JSON array at beginning of file")
	}

	for decoder.More() {
		var rawEvent json.RawMessage
		err := decoder.Decode(&rawEvent)
		if err != nil {
			p.logError(fmt.Sprintf("skipping invalid event: %v", err))
			continue
		}

		event, err := p.parseEvent(rawEvent)
		if err != nil {
			p.logError(fmt.Sprintf("skipping invalid event: %v", err))
			continue
		}

		events = append(events, event)
	}

	return events, nil
}

// ParseFromCloudTrailAPI converts API responses to our internal model
func (p *Parser) ParseFromCloudTrailAPI(apiEvents []*cloudtrail.Event) []models.CloudTrailEvent {
	convertedEvents := make([]models.CloudTrailEvent, len(apiEvents))
	for i, apiEvent := range apiEvents {
		convertedEvents[i] = models.CloudTrailEvent{
			EventId:          awsStringToString(apiEvent.EventId),
			EventName:        awsStringToString(apiEvent.EventName),
			EventTime:        awsTimeToTime(apiEvent.EventTime),
			EventSource:      awsStringToString(apiEvent.EventSource),
			EventVersion:     awsStringToString(apiEvent.EventVersion),
			UserIdentity:     parseUserIdentity(apiEvent.UserIdentity),
			Resources:        parseResources(apiEvent.Resources),
			CloudTrailEvent:  awsStringToString(apiEvent.CloudTrailEvent),
			AdditionalEventData: parseAdditionalEventData(apiEvent.AdditionalEventData),
			SourceIPAddress:  awsStringToString(apiEvent.SourceIPAddress),
			UserAgent:        awsStringToString(apiEvent.UserAgent),
			ResourceName:     awsStringToString(apiEvent.ResourceName),
			ResourceType:     awsStringToString(apiEvent.ResourceType),
		}
	}
	return convertedEvents
}

// parseEvent converts raw JSON to CloudTrailEvent
func (p *Parser) parseEvent(rawEvent json.RawMessage) (models.CloudTrailEvent, error) {
	var event models.CloudTrailEvent
	err := json.Unmarshal(rawEvent, &event)
	if err != nil {
		return event, fmt.Errorf("failed to unmarshal event: %w", err)
	}

	return event, nil
}

// logError writes error messages to the configured error log
func (p *Parser) logError(message string) {
	timestamp := time.Now().Format(time.RFC3339)
	_, _ = fmt.Fprintf(p.errorLog, "[%s] ERROR: %s\n", timestamp, message)
}

// Helper functions for conversion
func awsStringToString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func awsTimeToTime(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

func parseUserIdentity(identity *cloudtrail.UserIdentity) models.UserIdentity {
	if identity == nil {
		return models.UserIdentity{}
	}
	return models.UserIdentity{
		Type:           awsStringToString(identity.Type),
		PrincipalId:    awsStringToString(identity.PrincipalId),
		Arn:            awsStringToString(identity.Arn),
		AccountId:      awsStringToString(identity.AccountId),
		InvokedBy:      awsStringToString(identity.InvokedBy),
		AccessKeyId:    awsStringToString(identity.AccessKeyId),
		SessionContext: parseSessionContext(identity.SessionContext),
		UserName:       awsStringToString(identity.UserName),
	}
}

func parseSessionContext(ctx *cloudtrail.SessionContext) models.SessionContext {
	if ctx == nil {
		return models.SessionContext{}
	}
	return models.SessionContext{
		Attributes: parseSessionAttributes(ctx.Attributes),
		SessionIssuer: parseSessionIssuer(ctx.SessionIssuer),
	}
}

func parseSessionAttributes(attrs *cloudtrail.Attributes) models.Attributes {
	if attrs == nil {
		return models.Attributes{}
	}
	return models.Attributes{
		MfaAuthenticated: awsStringToString(attrs.MfaAuthenticated),
		CreationDate:     awsStringToString(attrs.CreationDate),
	}
}

func parseSessionIssuer(issuer *cloudtrail.SessionIssuer) models.SessionIssuer {
	if issuer == nil {
		return models.SessionIssuer{}
	}
	return models.SessionIssuer{
		Type:        awsStringToString(issuer.Type),
		PrincipalId: awsStringToString(issuer.PrincipalId),
		Arn:         awsStringToString(issuer.Arn),
		AccountId:   awsStringToString(issuer.AccountId),
		UserName:    awsStringToString(issuer.UserName),
	}
}

func parseResources(resources []*cloudtrail.Resource) []models.Resource {
	converted := make([]models.Resource, len(resources))
	for i, r := range resources {
		converted[i] = models.Resource{
			ResourceType: awsStringToString(r.ResourceType),
			ResourceName: awsStringToString(r.ResourceName),
			ResourceArn:  awsStringToString(r.ResourceArn),
		}
	}
	return converted
}

func parseAdditionalEventData(data map[string]interface{}) map[string]interface{} {
	if data == nil {
		return make(map[string]interface{})
	}
	return data
}